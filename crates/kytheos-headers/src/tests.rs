use super::*;
use futures::executor::block_on;
use kytheos_core::net::{DnsAnswer, DnsStatus, HttpResponse, NetError, RecordType};
use kytheos_core::Grade;
use std::cell::RefCell;
use std::collections::HashMap;

/// DNS: every name answers 93.184.215.14 unless told otherwise.
#[derive(Default)]
struct FakeDns {
    a: HashMap<String, Vec<String>>,
    aaaa: HashMap<String, Vec<String>>,
    fail: bool,
}

impl FakeDns {
    fn a(mut self, name: &str, ips: &[&str]) -> Self {
        self.a
            .insert(name.into(), ips.iter().map(|s| s.to_string()).collect());
        self
    }
    fn aaaa(mut self, name: &str, ips: &[&str]) -> Self {
        self.aaaa
            .insert(name.into(), ips.iter().map(|s| s.to_string()).collect());
        self
    }
}

impl Resolver for FakeDns {
    async fn query(&self, name: &str, rtype: RecordType) -> Result<DnsAnswer, NetError> {
        if self.fail {
            return Err(NetError::Timeout);
        }
        let records = match rtype {
            RecordType::A => self
                .a
                .get(name)
                .cloned()
                .unwrap_or_else(|| vec!["93.184.215.14".into()]),
            RecordType::Aaaa => self.aaaa.get(name).cloned().unwrap_or_default(),
            _ => Vec::new(),
        };
        Ok(DnsAnswer {
            status: DnsStatus::NoError,
            records,
            authenticated: false,
        })
    }
}

/// Web: listed pages answer; anything else fails to connect. Every request is recorded.
#[derive(Default)]
struct FakeHttp {
    pages: HashMap<String, HttpResponse>,
    asked: RefCell<Vec<String>>,
}

impl FakeHttp {
    fn page(mut self, url: &str, status: u16, headers: &[(&str, &str)]) -> Self {
        self.pages.insert(
            url.into(),
            HttpResponse {
                status,
                headers: headers
                    .iter()
                    .map(|(k, v)| (k.to_ascii_lowercase(), v.to_string()))
                    .collect(),
                body: String::new(),
            },
        );
        self
    }
    fn redirect(self, from: &str, to: &str) -> Self {
        self.page(from, 301, &[("location", to)])
    }
}

impl Http for FakeHttp {
    async fn get(&self, url: &str, headers: &[(&str, &str)]) -> Result<HttpResponse, NetError> {
        assert!(url.starts_with("https://"), "plain request to {url}");
        assert!(headers.contains(&("origin", fetch::PROBE_ORIGIN)));
        self.asked.borrow_mut().push(url.to_string());
        self.pages
            .get(url)
            .cloned()
            .ok_or_else(|| NetError::Connect("no route".into()))
    }
}

fn run(input: &str, dns: &FakeDns, http: &FakeHttp) -> HeadersResult {
    let parsed = parse(input).unwrap_or_else(|e| panic!("{input}: {e}"));
    block_on(check(&parsed, dns, http))
}

fn find<'a>(r: &'a HeadersResult, id: &str) -> &'a Check {
    r.report
        .checks
        .iter()
        .find(|c| c.id == id)
        .unwrap_or_else(|| panic!("missing check {id}"))
}

const GOOD: &[(&str, &str)] = &[
    (
        "strict-transport-security",
        "max-age=63072000; includeSubDomains; preload",
    ),
    (
        "content-security-policy",
        "default-src 'self'; script-src 'nonce-abc' 'strict-dynamic'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'",
    ),
    ("x-content-type-options", "nosniff"),
    ("referrer-policy", "strict-origin-when-cross-origin"),
    ("permissions-policy", "camera=(), microphone=()"),
    ("cross-origin-opener-policy", "same-origin"),
    ("set-cookie", "__Host-sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax"),
    ("cache-control", "no-store"),
    ("server", "cloudflare"),
];

#[test]
fn well_configured_page_gets_an_a() {
    let http = FakeHttp::default().page("https://good.example.com/", 200, GOOD);
    let r = run("good.example.com", &FakeDns::default(), &http);
    assert_eq!(r.report.kind, "headers-check");
    assert_eq!(
        r.report.score.grade,
        Some(Grade::A),
        "{:#?}",
        r.report.checks
    );
    assert_eq!(r.report.score.points, 100);
    assert_eq!(r.http_status, Some(200));
    assert_eq!(r.final_url.as_deref(), Some("https://good.example.com/"));
    assert_eq!(r.cookie_names, vec!["__Host-sid".to_string()]);
    for c in &r.report.checks {
        assert!(c.status != Status::Error, "{}", c.id);
        assert!(!c.evidence.is_empty(), "{} has no evidence", c.id);
        if matches!(c.status, Status::Warn | Status::Fail) {
            assert!(c.fix.is_some(), "{} has no fix", c.id);
        }
    }
    let json = serde_json::to_string(&r).unwrap_or_default();
    assert!(!json.contains("abc; Path"), "cookie value leaked");
}

#[test]
fn bare_page_fails_and_every_finding_has_a_fix() {
    let http = FakeHttp::default().page(
        "https://bare.example.com/",
        200,
        &[
            ("server", "Apache/2.4.41 (Ubuntu)"),
            ("x-powered-by", "PHP/7.4.3"),
            ("set-cookie", "PHPSESSID=deadbeef; path=/"),
        ],
    );
    let r = run("https://bare.example.com", &FakeDns::default(), &http);
    assert!(matches!(
        r.report.score.grade,
        Some(Grade::C | Grade::D | Grade::F)
    ));
    assert_eq!(find(&r, "headers.hsts").status, Status::Fail);
    assert_eq!(find(&r, "headers.csp").status, Status::Fail);
    assert_eq!(find(&r, "headers.cookies").status, Status::Fail);
    assert_eq!(find(&r, "headers.disclosure").status, Status::Warn);
    for c in r.report.actions() {
        assert!(c.fix.is_some(), "{} has no fix", c.id);
    }
    assert!(!serde_json::to_string(&r)
        .unwrap_or_default()
        .contains("deadbeef"));
}

#[test]
fn follows_redirects_and_grades_the_final_page() {
    let http = FakeHttp::default()
        .redirect("https://example.com/", "https://www.example.com/")
        .page("https://www.example.com/", 302, &[("location", "/en/")])
        .page("https://www.example.com/en/", 200, GOOD);
    let r = run("http://example.com", &FakeDns::default(), &http);
    assert!(r.upgraded_from_http);
    assert_eq!(r.redirects.len(), 2);
    assert_eq!(r.redirects[1].location, "https://www.example.com/en/");
    assert_eq!(r.final_url.as_deref(), Some("https://www.example.com/en/"));
    assert_eq!(r.report.score.grade, Some(Grade::A));
    let page = find(&r, "headers.page");
    assert_eq!(page.evidence.len(), 4, "{page:#?}");
}

#[test]
fn stops_after_five_redirects_without_a_grade() {
    let mut http = FakeHttp::default();
    for i in 0..10 {
        http = http.redirect(
            &format!("https://loop.example.com/{i}"),
            &format!("/{}", i + 1),
        );
    }
    let r = run("loop.example.com/0", &FakeDns::default(), &http);
    assert_eq!(r.report.score.grade, None);
    assert!(r.report.score.incomplete);
    assert_eq!(http.asked.borrow().len(), fetch::MAX_REDIRECTS + 1);
    assert_eq!(find(&r, "headers.page").status, Status::Error);
    assert_eq!(find(&r, "headers.headers").status, Status::Error);
}

#[test]
fn never_follows_a_redirect_to_plain_http() {
    let http =
        FakeHttp::default().redirect("https://down.example.com/", "http://down.example.com/");
    let r = run("down.example.com", &FakeDns::default(), &http);
    let page = find(&r, "headers.page");
    assert_eq!(page.status, Status::Fail);
    assert!(page.fix.is_some());
    assert_eq!(r.report.score.grade, None);
    assert_eq!(http.asked.borrow().len(), 1);
}

#[test]
fn never_follows_redirects_to_internal_hosts() {
    for location in [
        "https://127.0.0.1/",
        "https://169.254.169.254/latest/meta-data/",
        "https://[::1]/",
        "https://10.0.0.5/admin",
        "https://localhost/",
        "https://db.internal/",
        "https://router.home.arpa/",
        "https://example.com:8443/",
        "https://user:pw@example.com/",
        "ftp://example.com/",
        "file:///etc/passwd",
    ] {
        let http = FakeHttp::default().redirect("https://redir.example.com/", location);
        let r = run("redir.example.com", &FakeDns::default(), &http);
        assert_eq!(r.report.score.grade, None, "{location}");
        assert_eq!(find(&r, "headers.page").status, Status::Error, "{location}");
        assert_eq!(http.asked.borrow().len(), 1, "{location}");
    }
}

#[test]
fn refuses_names_that_resolve_to_private_addresses() {
    for ip in [
        "127.0.0.1",
        "10.1.2.3",
        "192.168.1.1",
        "169.254.169.254",
        "100.64.0.1",
    ] {
        let dns = FakeDns::default().a("sneaky.example.com", &[ip]);
        let http = FakeHttp::default().page("https://sneaky.example.com/", 200, GOOD);
        let r = run("sneaky.example.com", &dns, &http);
        let page = find(&r, "headers.page");
        assert_eq!(page.status, Status::Error, "{ip}");
        assert!(page.summary.contains("private"), "{ip}");
        assert_eq!(r.report.score.grade, None);
        assert!(http.asked.borrow().is_empty(), "{ip} was fetched");
    }
    // One private address among public ones is enough to refuse.
    let dns = FakeDns::default()
        .a("mixed.example.com", &["93.184.215.14"])
        .aaaa("mixed.example.com", &["fd00::1"]);
    let http = FakeHttp::default().page("https://mixed.example.com/", 200, GOOD);
    let r = run("mixed.example.com", &dns, &http);
    assert_eq!(find(&r, "headers.page").status, Status::Error);
    assert!(http.asked.borrow().is_empty());
}

#[test]
fn a_redirect_to_a_name_with_a_private_address_is_refused() {
    let dns = FakeDns::default().a("inside.example.net", &["127.0.0.1"]);
    let http = FakeHttp::default()
        .redirect("https://start.example.com/", "https://inside.example.net/")
        .page("https://inside.example.net/", 200, GOOD);
    let r = run("start.example.com", &dns, &http);
    assert_eq!(find(&r, "headers.page").status, Status::Error);
    assert_eq!(r.report.score.grade, None);
    assert_eq!(
        *http.asked.borrow(),
        vec!["https://start.example.com/".to_string()]
    );
}

#[test]
fn network_failures_are_never_graded() {
    let r = run(
        "gone.example.com",
        &FakeDns {
            fail: true,
            ..FakeDns::default()
        },
        &FakeHttp::default(),
    );
    assert_eq!(r.report.score.grade, None);
    assert_eq!(find(&r, "headers.page").status, Status::Error);

    let dns = FakeDns::default().a("empty.example.com", &[]);
    let r = run("empty.example.com", &dns, &FakeHttp::default());
    assert_eq!(r.report.score.grade, None);
    assert!(find(&r, "headers.page").summary.contains("no address"));

    let r = run(
        "down.example.com",
        &FakeDns::default(),
        &FakeHttp::default(),
    );
    let page = find(&r, "headers.page");
    assert_eq!(page.status, Status::Error);
    assert_eq!(r.report.score.grade, None);
    assert!(r.final_url.is_none() && r.http_status.is_none());
}

#[test]
fn error_pages_are_graded_as_sent() {
    let http = FakeHttp::default().page("https://e.example.com/missing", 404, GOOD);
    let r = run("e.example.com/missing", &FakeDns::default(), &http);
    assert_eq!(find(&r, "headers.page").status, Status::Info);
    assert_eq!(r.http_status, Some(404));
    assert_eq!(r.report.score.grade, Some(Grade::A));
}

#[test]
fn a_redirect_without_location_is_the_page() {
    let http = FakeHttp::default().page("https://odd.example.com/", 302, GOOD);
    let r = run("odd.example.com", &FakeDns::default(), &http);
    assert!(r.redirects.is_empty());
    assert_eq!(r.http_status, Some(302));
}

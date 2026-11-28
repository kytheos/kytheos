use super::*;
use futures::executor::block_on;
use kytheos_core::Grade;
use std::collections::HashMap;

#[derive(Default)]
struct FakeDns {
    records: HashMap<(String, RecordType), Vec<String>>,
    authenticated: bool,
    fail: bool,
}

impl FakeDns {
    fn with(mut self, name: &str, rtype: RecordType, values: &[&str]) -> Self {
        self.records.insert(
            (name.to_string(), rtype),
            values.iter().map(|v| v.to_string()).collect(),
        );
        self
    }
}

impl Resolver for FakeDns {
    async fn query(&self, name: &str, rtype: RecordType) -> Result<DnsAnswer, NetError> {
        if self.fail {
            return Err(NetError::Timeout);
        }
        let records = self
            .records
            .get(&(name.to_string(), rtype))
            .cloned()
            .unwrap_or_default();
        Ok(DnsAnswer {
            status: DnsStatus::NoError,
            records,
            authenticated: self.authenticated,
        })
    }
}

#[derive(Default)]
struct FakeHttp {
    pages: HashMap<String, HttpResponse>,
}

impl FakeHttp {
    fn page(mut self, url: &str, status: u16, headers: &[(&str, &str)], body: &str) -> Self {
        self.pages.insert(
            url.to_string(),
            HttpResponse {
                status,
                headers: headers
                    .iter()
                    .map(|(k, v)| (k.to_ascii_lowercase(), v.to_string()))
                    .collect(),
                body: body.to_string(),
            },
        );
        self
    }
}

impl Http for FakeHttp {
    async fn get(&self, url: &str, _headers: &[(&str, &str)]) -> Result<HttpResponse, NetError> {
        self.pages
            .get(url)
            .cloned()
            .ok_or_else(|| NetError::Connect("no route".into()))
    }
}

fn find<'a>(r: &'a Report, id: &str) -> &'a Check {
    r.checks
        .iter()
        .find(|c| c.id == id)
        .unwrap_or_else(|| panic!("missing check {id}"))
}

fn well_configured() -> (FakeDns, FakeHttp) {
    let d = "good.test.kytheos.com";
    let dns = FakeDns {
        authenticated: true,
        ..Default::default()
    }
    .with(d, RecordType::Mx, &["10 mx1.good.test.kytheos.com."])
    .with(
        d,
        RecordType::Txt,
        &["v=spf1 include:_spf.google.com -all", "some-verification=1"],
    )
    .with(
        &format!("_dmarc.{d}"),
        RecordType::Txt,
        &["v=DMARC1; p=reject; rua=mailto:d@x.com"],
    )
    .with(
        &format!("_mta-sts.{d}"),
        RecordType::Txt,
        &["v=STSv1; id=1"],
    )
    .with(
        &format!("_smtp._tls.{d}"),
        RecordType::Txt,
        &["v=TLSRPTv1; rua=mailto:t@x.com"],
    )
    .with(
        &format!("google._domainkey.{d}"),
        RecordType::Txt,
        &["v=DKIM1; k=rsa; p=MIIB"],
    )
    .with(
        "_spf.google.com",
        RecordType::Txt,
        &["v=spf1 include:_netblocks.google.com ~all"],
    )
    .with(
        "_netblocks.google.com",
        RecordType::Txt,
        &["v=spf1 ip4:203.0.113.0/24 ~all"],
    )
    .with(d, RecordType::Caa, &["0 issue \"letsencrypt.org\""])
    .with(d, RecordType::A, &["203.0.113.10"]);
    let http = FakeHttp::default()
        .page(
            &format!("https://mta-sts.{d}/.well-known/mta-sts.txt"),
            200,
            &[],
            "version: STSv1\nmode: enforce\nmx: mx1.good.test.kytheos.com\nmax_age: 604800",
        )
        .page(
            &format!("https://{d}/"),
            200,
            &[
                ("Strict-Transport-Security", "max-age=63072000; includeSubDomains"),
                ("Content-Security-Policy", "default-src 'self'; script-src 'nonce-abc' 'strict-dynamic'; frame-ancestors 'none'"),
                ("X-Content-Type-Options", "nosniff"),
                ("Referrer-Policy", "strict-origin-when-cross-origin"),
            ],
            "",
        )
        .page(&format!("http://{d}/"), 301, &[("Location", &format!("https://{d}/"))], "");
    (dns, http)
}

#[test]
fn well_configured_domain_scores_a() {
    let (dns, http) = well_configured();
    let r = block_on(check_domain("good.test.kytheos.com", &dns, &http));
    assert_eq!(r.score.grade, Some(Grade::A), "{:#?}", r.actions());
    assert!(!r.score.incomplete);
    for id in [
        "email.spf",
        "email.dmarc",
        "email.mta_sts",
        "email.tls_rpt",
        "dns.dnssec",
        "dns.caa",
        "web.https",
        "web.redirect",
        "web.hsts",
        "web.csp",
        "web.nosniff",
        "web.framing",
    ] {
        assert_eq!(find(&r, id).status, Status::Pass, "{id}");
    }
    assert_eq!(find(&r, "email.dkim").status, Status::Pass);
}

#[test]
fn bare_domain_fails_email_checks_with_fixes() {
    let d = "bare.test.kytheos.com";
    let dns = FakeDns::default().with(d, RecordType::A, &["203.0.113.20"]);
    let http = FakeHttp::default().page(&format!("https://{d}/"), 200, &[], "");
    let r = block_on(check_domain(d, &dns, &http));
    let spf = find(&r, "email.spf");
    assert_eq!(spf.status, Status::Fail);
    assert!(spf.fix.is_some());
    assert_eq!(find(&r, "email.dmarc").status, Status::Fail);
    assert_eq!(find(&r, "web.hsts").status, Status::Warn);
    assert_eq!(find(&r, "web.csp").status, Status::Warn);
    assert_eq!(find(&r, "dns.dnssec").status, Status::Warn);
    assert!(
        r.score.grade >= Some(Grade::D),
        "grade {:?} points {}",
        r.score.grade,
        r.score.points
    );
}

#[test]
fn plus_all_is_critical() {
    let d = "open.test.kytheos.com";
    let dns = FakeDns::default().with(d, RecordType::Txt, &["v=spf1 +all"]);
    let r = block_on(check_domain(d, &dns, &FakeHttp::default()));
    let spf = find(&r, "email.spf");
    assert_eq!(spf.status, Status::Fail);
    assert_eq!(spf.severity, Severity::Critical);
}

#[test]
fn two_spf_records_fail() {
    let d = "dup.test.kytheos.com";
    let dns = FakeDns::default().with(
        d,
        RecordType::Txt,
        &["v=spf1 -all", "v=spf1 include:x ~all"],
    );
    let r = block_on(check_domain(d, &dns, &FakeHttp::default()));
    assert_eq!(find(&r, "email.spf").status, Status::Fail);
}

#[test]
fn dmarc_none_warns() {
    let d = "mon.test.kytheos.com";
    let dns = FakeDns::default().with(
        &format!("_dmarc.{d}"),
        RecordType::Txt,
        &["v=DMARC1; p=none; rua=mailto:x@y.z"],
    );
    let r = block_on(check_domain(d, &dns, &FakeHttp::default()));
    let c = find(&r, "email.dmarc");
    assert_eq!(c.status, Status::Warn);
    assert_eq!(c.evidence[0].observed, "v=DMARC1; p=none; rua=mailto:x@y.z");
}

#[test]
fn https_failure_is_reported() {
    let d = "nocert.test.kytheos.com";
    let dns = FakeDns::default().with(d, RecordType::A, &["203.0.113.30"]);
    let r = block_on(check_domain(d, &dns, &FakeHttp::default()));
    assert_eq!(find(&r, "web.https").status, Status::Fail);
    assert!(r.checks.iter().all(|c| c.id != "web.hsts"));
}

#[test]
fn dns_errors_never_pass() {
    let dns = FakeDns {
        fail: true,
        ..Default::default()
    };
    let r = block_on(check_domain(
        "down.test.kytheos.com",
        &dns,
        &FakeHttp::default(),
    ));
    assert!(r.score.incomplete);
    assert_eq!(r.score.grade, None, "never grade what we could not see");
    for id in [
        "email.spf",
        "email.dmarc",
        "email.mta_sts",
        "email.tls_rpt",
        "email.dkim",
        "dns.dnssec",
        "dns.caa",
        "web.https",
    ] {
        assert_eq!(find(&r, id).status, Status::Error, "{id}");
    }
    assert!(r.checks.iter().all(|c| c.status != Status::Pass));
}

#[test]
fn mta_sts_record_without_policy_fails() {
    let d = "sts.test.kytheos.com";
    let dns = FakeDns::default()
        .with(d, RecordType::Mx, &["10 mx.sts.test.kytheos.com."])
        .with(
            &format!("_mta-sts.{d}"),
            RecordType::Txt,
            &["v=STSv1; id=1"],
        );
    let r = block_on(check_domain(d, &dns, &FakeHttp::default()));
    assert_eq!(find(&r, "email.mta_sts").status, Status::Fail);
}

#[test]
fn report_serialises_to_json() {
    let (dns, http) = well_configured();
    let r = block_on(check_domain("good.test.kytheos.com", &dns, &http));
    let json = serde_json::to_string(&r).unwrap_or_default();
    assert!(json.contains("\"kind\":\"domain-check\""));
    assert!(json.contains("\"grade\":\"A\""));
}

#[test]
fn max_age_parser() {
    assert_eq!(
        parse_max_age("max-age=31536000; includeSubDomains"),
        Some(31_536_000)
    );
    assert_eq!(
        parse_max_age("includeSubDomains; max-age=\"600\""),
        Some(600)
    );
    assert_eq!(parse_max_age("preload"), None);
}

fn dmarc_status(r: &Report) -> Status {
    find(r, "email.dmarc").status
}

#[test]
fn ipv6_only_site_is_checked() {
    let d = "v6.test.kytheos.com";
    let dns = FakeDns::default().with(d, RecordType::Aaaa, &["2001:db8::1"]);
    let r = block_on(check_domain(d, &dns, &FakeHttp::default()));
    // No HTTPS answer from the fake, so the web check must run and fail rather than be skipped.
    assert_eq!(find(&r, "web.https").status, Status::Fail);
}

#[test]
fn two_dmarc_records_fail() {
    let d = "twodmarc.test.kytheos.com";
    let dns = FakeDns::default().with(
        &format!("_dmarc.{d}"),
        RecordType::Txt,
        &["v=DMARC1; p=reject; rua=mailto:a@x.com", "v=DMARC1; p=none"],
    );
    let r = block_on(check_domain(d, &dns, &FakeHttp::default()));
    assert_eq!(dmarc_status(&r), Status::Fail);
}

#[test]
fn subdomain_inherits_parent_dmarc() {
    let dns = FakeDns::default().with(
        "_dmarc.example-org.test",
        RecordType::Txt,
        &["v=DMARC1; p=none; sp=reject; rua=mailto:a@x.com"],
    );
    let r = block_on(check_domain(
        "mail.example-org.test",
        &dns,
        &FakeHttp::default(),
    ));
    let c = find(&r, "email.dmarc");
    assert_eq!(c.status, Status::Pass, "{}", c.summary);
    assert!(c.summary.contains("inherited"));
    assert_eq!(c.evidence[0].source, "TXT _dmarc.example-org.test");
}

#[test]
fn implicit_mx_counts_as_receiving_mail() {
    let d = "implicit.test.kytheos.com";
    let dns = FakeDns::default().with(d, RecordType::A, &["203.0.113.40"]);
    let r = block_on(check_domain(d, &dns, &FakeHttp::default()));
    assert_eq!(find(&r, "email.mta_sts").status, Status::Warn);
    assert_eq!(find(&r, "email.tls_rpt").status, Status::Warn);
    assert!(find(&r, "email.mx").summary.contains("implicit MX"));
}

#[test]
fn null_mx_does_not_receive_mail() {
    let d = "nullmx.test.kytheos.com";
    let dns = FakeDns::default().with(d, RecordType::Mx, &["0 ."]).with(
        d,
        RecordType::A,
        &["203.0.113.41"],
    );
    let r = block_on(check_domain(d, &dns, &FakeHttp::default()));
    assert_eq!(find(&r, "email.mta_sts").status, Status::Info);
}

#[test]
fn nested_spf_lookups_over_limit_fail() {
    let d = "deep.test.kytheos.com";
    let mut dns = FakeDns::default().with(
        d,
        RecordType::Txt,
        &["v=spf1 include:a.spf.test include:b.spf.test -all"],
    );
    for n in ["a", "b"] {
        dns = dns.with(
            &format!("{n}.spf.test"),
            RecordType::Txt,
            &["v=spf1 a mx include:c.spf.test ~all"],
        );
    }
    dns = dns.with(
        "c.spf.test",
        RecordType::Txt,
        &["v=spf1 a mx exists:x.test ~all"],
    );
    let r = block_on(check_domain(d, &dns, &FakeHttp::default()));
    let spf = find(&r, "email.spf");
    assert_eq!(spf.status, Status::Fail, "{}", spf.summary);
    assert!(spf.summary.contains("more than 10"));
}

#[test]
fn spf_include_without_record_fails() {
    let d = "brokeninc.test.kytheos.com";
    let dns = FakeDns::default().with(d, RecordType::Txt, &["v=spf1 include:gone.test -all"]);
    let r = block_on(check_domain(d, &dns, &FakeHttp::default()));
    assert_eq!(find(&r, "email.spf").status, Status::Fail);
}

fn site_with_headers(csp: &str) -> Report {
    let d = "hdr.test.kytheos.com";
    let dns = FakeDns::default().with(d, RecordType::A, &["203.0.113.50"]);
    let http = FakeHttp::default().page(
        &format!("https://{d}/"),
        200,
        &[
            ("Content-Security-Policy", csp),
            ("X-Frame-Options", "DENY"),
        ],
        "",
    );
    block_on(check_domain(d, &dns, &http))
}

#[test]
fn permissive_frame_ancestors_fails_framing() {
    let r = site_with_headers("default-src 'self'; frame-ancestors *");
    assert_eq!(find(&r, "web.framing").status, Status::Warn);
    let r = site_with_headers("default-src 'self'; frame-ancestors 'none'");
    assert_eq!(find(&r, "web.framing").status, Status::Pass);
}

#[test]
fn permissive_csp_warns() {
    assert_eq!(
        find(&site_with_headers("script-src * 'unsafe-eval'"), "web.csp").status,
        Status::Warn
    );
    assert_eq!(
        find(&site_with_headers("upgrade-insecure-requests"), "web.csp").status,
        Status::Warn
    );
}

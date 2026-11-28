//! Link checks. The link is parsed with the WHATWG URL rules browsers use, then
//! checked for the tricks scam links rely on. Network use: link shorteners
//! (to see where a short link leads, shorteners only), public DNS and RDAP.
//! The destination site itself is never contacted.

use crate::brands::{self, How};
use crate::rdap;
use crate::skeleton::{mixing, reads_as_latin, scripts, Mixing};
use crate::{any_incomplete, sort_checks, Env, Verdict};
use kytheos_core::net::{DnsStatus, Http, RecordType, Resolver};
use kytheos_core::{Check, Severity, Status};
use serde::Serialize;
use std::fmt;
use url::{Host, Url};

pub const MAX_LINK_CHARS: usize = 2048;

/// Shorteners we ask where a link leads. Only these hosts are ever fetched.
pub const SHORTENERS: &[&str] = &[
    "bit.ly",
    "bitly.com",
    "tinyurl.com",
    "t.co",
    "goo.gl",
    "ow.ly",
    "is.gd",
    "v.gd",
    "cutt.ly",
    "rebrand.ly",
    "shorturl.at",
    "rb.gy",
    "tiny.cc",
    "t.ly",
    "s.id",
    "buff.ly",
    "bl.ink",
    "lnkd.in",
    "amzn.to",
    "qrco.de",
    "clck.ru",
];

/// At most this many shortener hops are followed.
pub const MAX_HOPS: usize = 3;

/// Most network requests one link can cost: shortener hops, A, AAAA, RDAP and one RDAP redirect.
pub const MAX_LINK_REQUESTS: usize = MAX_HOPS + 4;

/// File endings that install or run software.
const RISKY_FILES: &[&str] = &[
    "apk", "xapk", "apks", "exe", "scr", "msi", "bat", "cmd", "ps1", "vbs", "jar", "hta", "lnk",
    "dmg", "pkg", "iso",
];

const DAY: i64 = 86_400;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkError {
    Empty,
    TooLong,
    NotALink,
    UnsupportedScheme(String),
}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            LinkError::Empty => f.write_str("Paste a link, for example https://example.com/page."),
            LinkError::TooLong => {
                write!(f, "That link is longer than {MAX_LINK_CHARS} characters.")
            }
            LinkError::NotALink => f.write_str("That does not look like a web link."),
            LinkError::UnsupportedScheme(s) => {
                write!(
                    f,
                    "Guardian checks web links. \"{s}:\" links are not supported."
                )
            }
        }
    }
}

impl std::error::Error for LinkError {}

/// The result for one link.
#[derive(Debug, Clone, Serialize)]
pub struct LinkResult {
    pub kind: &'static str,
    pub engine_version: &'static str,
    /// The link as checked (normalised).
    pub link: String,
    /// The host in ASCII (punycode) form.
    pub host: String,
    /// How a browser shows the host, when different.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub host_unicode: Option<String>,
    /// Where a short link leads, when it was a short link.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub destination: Option<String>,
    pub verdict: Verdict,
    /// True when some checks could not be completed.
    pub incomplete: bool,
    pub checks: Vec<Check>,
}

/// Parse what a person pasted into a URL. Links without a scheme are read as https.
pub fn parse(input: &str) -> Result<Url, LinkError> {
    let s = input
        .trim()
        .trim_matches(|c: char| c == '<' || c == '>' || c == '"' || c == '\'');
    if s.is_empty() {
        return Err(LinkError::Empty);
    }
    if s.chars().count() > MAX_LINK_CHARS {
        return Err(LinkError::TooLong);
    }
    let lower = s.to_ascii_lowercase();
    let has_scheme = lower
        .split_once(':')
        .map(|(scheme, rest)| {
            !scheme.is_empty()
                && scheme
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
                && (rest.starts_with("//")
                    || matches!(
                        scheme,
                        "javascript" | "data" | "vbscript" | "mailto" | "tel"
                    ))
        })
        .unwrap_or(false);
    let candidate = if has_scheme {
        s.to_string()
    } else {
        format!("https://{s}")
    };
    let url = Url::parse(&candidate).map_err(|_| LinkError::NotALink)?;
    match url.scheme() {
        "http" | "https" | "javascript" | "data" | "vbscript" => {}
        other => return Err(LinkError::UnsupportedScheme(other.to_string())),
    }
    if matches!(url.scheme(), "http" | "https") {
        match url.host() {
            Some(Host::Domain(d)) if d.contains('.') => {}
            Some(Host::Ipv4(_)) | Some(Host::Ipv6(_)) => {}
            _ => return Err(LinkError::NotALink),
        }
    }
    Ok(url)
}

/// The registrable domain (`example.co.in` for `www.example.co.in`) and its brand label.
pub fn registrable(host: &str) -> Option<(String, String)> {
    let (label, suffix) = kytheos_lookalike::generate::split(host)?;
    Some((format!("{label}.{suffix}"), label))
}

/// True for a brand's own address or a restricted ending (`.bank.in`, `.gov.sg`).
pub fn is_trusted_host(host: &str) -> bool {
    brands::official_brand(host).is_some() || brands::restricted_suffix(host).is_some()
}

fn unicode_host(host: &str) -> String {
    let (u, _) = idna::domain_to_unicode(host);
    u
}

/// Checks that need nothing but the link itself.
pub fn structural_checks(url: &Url, raw: &str) -> Vec<Check> {
    let mut checks = Vec::new();
    let shown = url.as_str().to_string();

    if url.scheme() == "http" {
        checks.push(
            Check::new(
                "link.http",
                "Not encrypted",
                Status::Info,
                Severity::Low,
                "The link uses http, so anything you type on the page can be read on the way.",
            )
            .evidence("Link", &shown)
            .fix("Never enter passwords, card details or codes on a page that is not https."),
        );
    }

    if !url.username().is_empty() || url.password().is_some() {
        let host = url.host_str().unwrap_or_default();
        checks.push(
            Check::new(
                "link.userinfo",
                "Hidden real address",
                Status::Fail,
                Severity::High,
                format!("Everything before the @ is decoration. This link really goes to {host}."),
            )
            .evidence("Link", &shown)
            .fix("Do not open it. A real company never needs this trick."),
        );
    }

    let host = match url.host() {
        Some(Host::Domain(d)) => d.to_string(),
        Some(Host::Ipv4(ip)) => {
            checks.push(ip_check(&ip.to_string(), &shown));
            return checks;
        }
        Some(Host::Ipv6(ip)) => {
            checks.push(ip_check(&ip.to_string(), &shown));
            return checks;
        }
        None => return checks,
    };

    if let Some(port) = url.port() {
        checks.push(
            Check::new(
                "link.port",
                "Unusual port",
                Status::Info,
                Severity::Low,
                format!("The link uses port {port}, which normal websites rarely do."),
            )
            .evidence("Link", &shown),
        );
    }

    // Percent codes in the host part of what was pasted hide the real letters.
    let authority = raw
        .split_once("://")
        .map(|(_, r)| r)
        .unwrap_or(raw)
        .split(['/', '?', '#'])
        .next()
        .unwrap_or_default();
    if authority.contains('%') {
        checks.push(
            Check::new(
                "link.encoded",
                "Disguised characters",
                Status::Warn,
                Severity::Medium,
                format!(
                    "The address is written with codes instead of letters. It decodes to {host}."
                ),
            )
            .evidence("Link as pasted", authority)
            .fix("Look at the decoded address before trusting the link."),
        );
    }

    if host.split('.').count() > 5 {
        checks.push(
            Check::new(
                "link.depth",
                "Very long address",
                Status::Info,
                Severity::Low,
                "The address has many parts, a trick to push the real domain out of view on a phone.",
            )
            .evidence("Host", &host),
        );
    }

    if let Some(c) = script_check(&host) {
        checks.push(c);
    }

    if let Some(ext) = risky_file(url) {
        checks.push(
            Check::new(
                "link.file",
                "Installs an app or program",
                Status::Fail,
                Severity::High,
                format!("The link downloads a .{ext} file, which can install software on your device."),
            )
            .evidence("Link", &shown)
            .fix("Install apps only from the official app store. Banks and government services never send app files in messages."),
        );
    }

    checks.extend(brand_checks(url, &host));
    checks
}

fn ip_check(ip: &str, shown: &str) -> Check {
    Check::new(
        "link.ip",
        "Raw IP address",
        Status::Fail,
        Severity::High,
        format!("The link points at the number {ip} instead of a name. Real companies use their own domain."),
    )
    .evidence("Link", shown)
    .fix("Do not open it or enter anything on the page.")
}

fn script_check(host: &str) -> Option<Check> {
    let uhost = unicode_host(host);
    if uhost == host {
        return None;
    }
    let mut all_scripts: Vec<&'static str> = Vec::new();
    let mut unusual: Option<String> = None;
    for label in uhost.split('.') {
        let used = scripts(label);
        for s in &used {
            if !all_scripts.contains(s) {
                all_scripts.push(s);
            }
        }
        let names = used.join(" and ");
        match mixing(label) {
            Mixing::Deceptive => {
                return Some(
                    Check::new(
                        "link.script",
                        "Mixed alphabets",
                        Status::Fail,
                        Severity::High,
                        format!("\"{label}\" mixes {names} letters, a classic way to copy a familiar name with letters that look the same."),
                    )
                    .evidence("Host as shown", &uhost)
                    .evidence("Host as registered", host)
                    .fix("Type the company's address yourself instead of using this link.")
                    .reference("https://www.unicode.org/reports/tr39/"),
                );
            }
            Mixing::Unusual if unusual.is_none() => {
                unusual = Some(format!(
                    "\"{label}\" mixes {names} letters, which is unusual in a web address."
                ));
            }
            _ => {}
        }
        if reads_as_latin(label) {
            return Some(
                Check::new(
                    "link.script",
                    "Foreign look-alike letters",
                    Status::Fail,
                    Severity::High,
                    format!("\"{label}\" is written in {names} letters that read exactly like Latin ones."),
                )
                .evidence("Host as shown", &uhost)
                .evidence("Host as registered", host)
                .fix("Type the company's address yourself instead of using this link.")
                .reference("https://www.unicode.org/reports/tr39/"),
            );
        }
    }
    if let Some(summary) = unusual {
        return Some(
            Check::new(
                "link.script",
                "Mixed alphabets",
                Status::Warn,
                Severity::Medium,
                summary,
            )
            .evidence("Host as shown", &uhost)
            .evidence("Host as registered", host)
            .fix("Check the address carefully, or type it yourself."),
        );
    }
    let written = if all_scripts.is_empty() {
        "letters outside the Latin alphabet".to_string()
    } else {
        format!("{} letters", all_scripts.join(" and "))
    };
    Some(
        Check::new(
            "link.script",
            "International name",
            Status::Info,
            Severity::Info,
            format!(
                "The address is written in {written}. That is normal for names in many languages."
            ),
        )
        .evidence("Host as shown", &uhost)
        .evidence("Host as registered", host),
    )
}

fn risky_file(url: &Url) -> Option<String> {
    let last = url.path_segments()?.next_back()?.to_ascii_lowercase();
    let (_, ext) = last.rsplit_once('.')?;
    RISKY_FILES.contains(&ext).then(|| ext.to_string())
}

/// True when `reg` is the brand's own name on a country ending (`hsbc.com.sg`) and the
/// brand already uses that name as its domain in another country (`hsbc.co.uk`).
fn regional_site_possible(reg: &str, label: &str, brand: &brands::Brand) -> bool {
    let tld = reg.rsplit('.').next().unwrap_or_default();
    let country_ending = tld.len() == 2 && tld.chars().all(|c| c.is_ascii_alphabetic());
    let used_elsewhere = brand.domains.iter().any(|d| {
        d.split_once('.').is_some_and(|(first, rest)| {
            first == label && rest.rsplit('.').next().is_some_and(|t| t.len() == 2)
        })
    });
    country_ending && used_elsewhere
}

fn brand_checks(url: &Url, host: &str) -> Vec<Check> {
    let shown = url.as_str();
    if let Some(b) = brands::official_brand(host) {
        return vec![Check::new(
            "link.brand",
            "Official address",
            Status::Pass,
            Severity::Info,
            format!("{host} is one of {}'s own addresses.", b.name),
        )
        .evidence("Host", host)];
    }
    if let Some((suffix, who)) = brands::restricted_suffix(host) {
        return vec![Check::new(
            "link.brand",
            "Restricted ending",
            Status::Pass,
            Severity::Info,
            format!("The address ends in .{suffix}, which only {who} can register."),
        )
        .evidence("Host", host)];
    }
    let mut out = Vec::new();
    // On a hosting platform the part the customer chose (`sbi-kyc` in `sbi-kyc.web.app`)
    // is what can imitate a brand; the platform's own name says nothing about the owner.
    let (reg, label, sub): (String, String, Vec<&str>) = if let Some((platform, platform_name)) =
        brands::hosting_platform(host)
    {
        out.push(
                Check::new(
                    "link.hosting",
                    "Shared hosting",
                    Status::Info,
                    Severity::Info,
                    format!("This page is on {platform_name}, where anyone can publish. Being there says nothing about who made it."),
                )
                .evidence("Host", host),
            );
        let left: Vec<&str> = host
            .strip_suffix(platform)
            .unwrap_or_default()
            .trim_end_matches('.')
            .split('.')
            .filter(|l| !l.is_empty())
            .collect();
        let Some((owner, rest)) = left.split_last() else {
            return out;
        };
        (
            format!("{owner}.{platform}"),
            (*owner).to_string(),
            rest.to_vec(),
        )
    } else {
        let Some((reg, label)) = registrable(host) else {
            return out;
        };
        let sub: Vec<&str> = host
            .strip_suffix(&reg)
            .unwrap_or_default()
            .trim_end_matches('.')
            .split('.')
            .filter(|l| !l.is_empty())
            .collect();
        (reg, label, sub)
    };
    let ulabel = unicode_host(&label);

    let m = brands::match_label(&ulabel).or_else(|| brands::match_subdomain(&sub));
    let Some(m) = m else {
        out.push(Check::new(
            "link.brand",
            "Brand look-alike",
            Status::Pass,
            Severity::Info,
            "The address does not imitate any of the banks, payment apps, government services, delivery companies or platforms we watch.",
        )
        .evidence("Domain", &reg));
        return out;
    };
    let name = m.brand.name;
    let official = m
        .brand
        .domains
        .iter()
        .find(|d| d.contains('.'))
        .copied()
        .unwrap_or_default();
    let (status, severity, summary) = match &m.how {
        How::LookAlike => (
            Status::Fail,
            Severity::Critical,
            format!("\"{}\" is spelt to look like {name}, but it is a different address.", m.matched),
        ),
        // One letter away is a warning on its own: ordinary words sit one letter from
        // some brands (discard and discord). A new domain still makes it high risk.
        How::Typo => (
            Status::Warn,
            Severity::High,
            format!("\"{}\" is one letter away from {name}. Check the spelling carefully.", m.matched),
        ),
        // The brand's exact name on a country ending, when the brand uses that name as
        // its domain in other countries (hsbc.com.sg beside hsbc.co.uk), may be a regional
        // site we do not list yet: a warning, not a verdict. Generic endings stay high risk.
        How::SameName if regional_site_possible(&reg, &label, m.brand) => (
            Status::Warn,
            Severity::High,
            format!("{reg} has {name}'s name on a country ending. It may be one of {name}'s regional sites that we do not list, or a fake. Compare it with {name}'s main site."),
        ),
        How::SameName => (
            Status::Fail,
            Severity::High,
            format!("{reg} uses {name}'s name but is not one of the addresses we know for {name}."),
        ),
        How::BrandPlusWord(w) => (
            Status::Fail,
            Severity::High,
            format!("{reg} joins {name}'s name with \"{w}\", a pattern used by fake login and support pages."),
        ),
        How::BrandPlusOther => (
            Status::Warn,
            Severity::Medium,
            format!("{reg} contains {name}'s name but is not one of the addresses we know for {name}."),
        ),
        How::Subdomain => (
            Status::Fail,
            Severity::High,
            format!("\"{}\" is put in front of {reg} to look like {name}. The real owner is {reg}.", m.matched),
        ),
    };
    let mut c = Check::new("link.brand", "Brand look-alike", status, severity, summary)
        .evidence("Link", shown)
        .evidence("Registered domain", &reg);
    if !official.is_empty() {
        c = c.evidence(format!("A known address for {name}"), official);
    }
    out.push(c.fix(format!(
        "Do not enter anything on this page. Open {name}'s official app, or type its address yourself."
    )));
    out
}

/// Check one link. Never returns `Ok` with fewer checks than it could do: a
/// network failure becomes an `Error` check, and the verdict says it is incomplete.
pub async fn check_link<R: Resolver, H: Http>(
    input: &str,
    env: &Env<'_, R, H>,
) -> Result<LinkResult, LinkError> {
    let url = parse(input)?;
    let mut checks = Vec::new();

    if matches!(url.scheme(), "javascript" | "data" | "vbscript") {
        checks.push(
            Check::new(
                "link.scheme",
                "Runs code",
                Status::Fail,
                Severity::Critical,
                format!(
                    "A \"{}:\" link runs code or opens hidden content instead of a website.",
                    url.scheme()
                ),
            )
            .evidence("Link", truncate(url.as_str(), 120))
            .fix("Do not open it."),
        );
        return Ok(finish(url.as_str(), String::new(), None, checks));
    }

    let mut target = url.clone();
    let mut destination = None;
    let host0 = url.host_str().unwrap_or_default().to_string();

    if SHORTENERS.contains(&host0.as_str()) {
        let (check, dest) = expand(&url, env.http).await;
        checks.push(check);
        if let Some(d) = dest {
            destination = Some(d.as_str().to_string());
            target = d;
        }
    }

    let raw = if destination.is_some() {
        target.as_str()
    } else {
        input.trim()
    };
    checks.extend(structural_checks(&target, raw));

    if let Some(Host::Domain(host)) = target.host() {
        let host = host.to_string();
        let trusted = brands::official_brand(&host).is_some()
            || brands::restricted_suffix(&host).is_some()
            || SHORTENERS.contains(&host.as_str());
        if !trusted {
            let exists = dns_check(&host, env, &mut checks).await;
            // A hosting platform's age is not the page's age, so it is not reported.
            if exists != Some(false) && brands::hosting_platform(&host).is_none() {
                age_check(&host, env, &mut checks).await;
            }
        }
    }

    let host = target.host_str().unwrap_or_default().to_string();
    Ok(finish(url.as_str(), host, destination, checks))
}

fn finish(
    link: &str,
    host: String,
    destination: Option<String>,
    mut checks: Vec<Check>,
) -> LinkResult {
    sort_checks(&mut checks);
    let uhost = unicode_host(&host);
    LinkResult {
        kind: "guardian_link",
        engine_version: crate::ENGINE_VERSION,
        link: link.to_string(),
        host_unicode: (uhost != host).then_some(uhost),
        host,
        destination,
        verdict: Verdict::from_checks(&checks),
        incomplete: any_incomplete(&checks),
        checks,
    }
}

fn truncate(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        let mut t: String = s.chars().take(n).collect();
        t.push('…');
        t
    }
}

/// Ask shorteners where a short link leads, following only shortener hops.
async fn expand<H: Http>(url: &Url, http: &H) -> (Check, Option<Url>) {
    let mut chain = vec![url.as_str().to_string()];
    let mut current = url.clone();
    for _ in 0..MAX_HOPS {
        let resp =
            match http.get(current.as_str(), &[]).await {
                Ok(r) => r,
                Err(e) => return (
                    Check::new(
                        "link.shortener",
                        "Short link",
                        Status::Error,
                        Severity::Medium,
                        "This is a short link and the shortener did not tell us where it leads.",
                    )
                    .evidence("Shortener", current.as_str())
                    .evidence("Error", e.to_string())
                    .fix("Do not open it until you know where it goes."),
                    None,
                ),
            };
        let next = if matches!(resp.status, 301 | 302 | 303 | 307 | 308) {
            resp.header("location").and_then(|l| current.join(l).ok())
        } else {
            None
        };
        let Some(next) = next.filter(|n| matches!(n.scheme(), "http" | "https")) else {
            return (
                Check::new(
                    "link.shortener",
                    "Short link",
                    Status::Error,
                    Severity::Medium,
                    "This is a short link and the shortener did not tell us where it leads.",
                )
                .evidence("Shortener", current.as_str())
                .evidence("Answer", format!("HTTP {}", resp.status))
                .fix("Do not open it until you know where it goes."),
                None,
            );
        };
        chain.push(next.as_str().to_string());
        let next_host = next.host_str().unwrap_or_default();
        if !SHORTENERS.contains(&next_host) {
            let mut c = Check::new(
                "link.shortener",
                "Short link",
                Status::Info,
                Severity::Info,
                format!(
                    "This short link opens {next_host}. The checks below are for that destination."
                ),
            );
            for (i, step) in chain.iter().enumerate() {
                c = c.evidence(
                    if i == 0 {
                        "Short link".to_string()
                    } else {
                        format!("Step {i}")
                    },
                    truncate(step, 200),
                );
            }
            return (c, Some(next));
        }
        current = next;
    }
    (
        Check::new(
            "link.shortener",
            "Short link",
            Status::Warn,
            Severity::Medium,
            format!("This link passes through more than {MAX_HOPS} shorteners, a way to hide where it goes."),
        )
        .evidence("Chain", chain.join(" → "))
        .fix("Do not open it."),
        None,
    )
}

/// Does the host exist in DNS? `Some(false)` for NXDOMAIN, `None` when the lookup failed.
async fn dns_check<R: Resolver, H: Http>(
    host: &str,
    env: &Env<'_, R, H>,
    checks: &mut Vec<Check>,
) -> Option<bool> {
    let failed = |checks: &mut Vec<Check>, e: String| {
        checks.push(
            Check::new(
                "link.dns",
                "Address lookup",
                Status::Error,
                Severity::Low,
                "We could not look the address up in DNS.",
            )
            .evidence(format!("DNS {host}"), e),
        );
        None
    };
    let a = match env.dns.query(host, RecordType::A).await {
        Ok(a) => a,
        Err(e) => return failed(checks, e.to_string()),
    };
    match a.status {
        DnsStatus::NxDomain => {
            checks.push(
                Check::new(
                    "link.dns",
                    "Address does not exist",
                    Status::Info,
                    Severity::Info,
                    "This address does not exist in DNS right now. The link is dead, or the site was taken down.",
                )
                .evidence(format!("DNS A {host}"), "NXDOMAIN"),
            );
            return Some(false);
        }
        DnsStatus::NoError => {}
        other => return failed(checks, format!("{other:?}")),
    }
    let mut records = a.records;
    let mut rtype = "A";
    if records.is_empty() {
        match env.dns.query(host, RecordType::Aaaa).await {
            Ok(r) if r.status == DnsStatus::NoError => {
                records = r.records;
                rtype = "AAAA";
            }
            Ok(r) => return failed(checks, format!("{:?}", r.status)),
            Err(e) => return failed(checks, e.to_string()),
        }
    }
    let observed = if records.is_empty() {
        "No address records".to_string()
    } else {
        records
            .iter()
            .take(2)
            .cloned()
            .collect::<Vec<_>>()
            .join(", ")
    };
    checks.push(
        Check::new(
            "link.dns",
            "Address exists",
            Status::Info,
            Severity::Info,
            if records.is_empty() {
                "The domain exists but points at no server, so the link may not open.".to_string()
            } else {
                "The address exists and points at a server.".to_string()
            },
        )
        .evidence(format!("DNS {rtype} {host}"), observed),
    );
    Some(true)
}

async fn age_check<R: Resolver, H: Http>(host: &str, env: &Env<'_, R, H>, checks: &mut Vec<Check>) {
    let Some((reg, _)) = registrable(host) else {
        return;
    };
    let tld = reg.rsplit('.').next().unwrap_or_default().to_string();
    let Some(bootstrap) = env.rdap else {
        checks.push(
            Check::new(
                "link.age",
                "Domain age",
                Status::Error,
                Severity::Medium,
                "We could not load the registry directory, so the domain's age was not checked.",
            )
            .evidence("Domain", &reg),
        );
        return;
    };
    let Some(url) = bootstrap.domain_url(&reg) else {
        checks.push(
            Check::new(
                "link.age",
                "Domain age",
                Status::Info,
                Severity::Info,
                format!("The registry for .{tld} does not publish registration dates (RDAP), so the age is unknown."),
            )
            .evidence("Domain", &reg),
        );
        return;
    };
    let accept = [("accept", "application/rdap+json")];
    let mut resp = env.http.get(&url, &accept).await;
    // Some registries answer with one redirect to the registrar's server.
    if let Ok(r) = &resp {
        if matches!(r.status, 301 | 302 | 303 | 307 | 308) {
            if let Some(loc) = r.header("location").filter(|l| l.starts_with("https://")) {
                let loc = loc.to_string();
                resp = env.http.get(&loc, &accept).await;
            }
        }
    }
    let source = format!(
        "RDAP {}",
        Url::parse(&url)
            .ok()
            .and_then(|u| u.host_str().map(str::to_string))
            .unwrap_or_default()
    );
    let resp = match resp {
        Ok(r) => r,
        Err(e) => {
            checks.push(
                Check::new(
                    "link.age",
                    "Domain age",
                    Status::Error,
                    Severity::Medium,
                    "The registry did not answer, so the domain's age was not checked.",
                )
                .evidence(source, e.to_string()),
            );
            return;
        }
    };
    if resp.status == 404 {
        checks.push(
            Check::new(
                "link.age",
                "Domain age",
                Status::Info,
                Severity::Info,
                format!("The registry has no record of {reg}. It may be unregistered or recently deleted."),
            )
            .evidence(source, "404 Not Found"),
        );
        return;
    }
    let Some((day, text)) = (resp.status == 200)
        .then(|| rdap::registration_day(&resp.body))
        .flatten()
    else {
        checks.push(
            Check::new(
                "link.age",
                "Domain age",
                Status::Error,
                Severity::Medium,
                "The registry's answer had no registration date we could read.",
            )
            .evidence(source, format!("HTTP {}", resp.status)),
        );
        return;
    };
    let today = env.now_unix.div_euclid(DAY);
    let age = (today - day).max(0);
    let (status, severity, summary, fix) = if age < 30 {
        (
            Status::Fail,
            Severity::High,
            format!("{reg} was registered {}. Scam sites are usually days or weeks old.", days_text(age)),
            Some("Treat it as a scam unless you can confirm it with the company through a channel you already trust."),
        )
    } else if age < 183 {
        (
            Status::Warn,
            Severity::Medium,
            format!("{reg} was registered {}, which is recent.", days_text(age)),
            Some("Be careful with new sites that ask for payment or personal details."),
        )
    } else {
        (
            Status::Pass,
            Severity::Info,
            format!("{reg} was registered {}.", years_text(age)),
            None,
        )
    };
    let mut c = Check::new("link.age", "Domain age", status, severity, summary)
        .evidence(source, format!("registered {text}"))
        .reference("https://www.rfc-editor.org/rfc/rfc9224");
    if let Some(f) = fix {
        c = c.fix(f);
    }
    checks.push(c);
}

fn days_text(days: i64) -> String {
    match days {
        0 => "today".into(),
        1 => "1 day ago".into(),
        d => format!("{d} days ago"),
    }
}

fn years_text(days: i64) -> String {
    let years = days / 365;
    match years {
        0 => format!("{} months ago", days / 30),
        1 => "about 1 year ago".into(),
        y => format!("about {y} years ago"),
    }
}

#[cfg(test)]
#[path = "link_tests.rs"]
pub(crate) mod tests;

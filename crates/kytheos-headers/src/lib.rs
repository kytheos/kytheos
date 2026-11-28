//! Kytheos security headers check.
//!
//! Loads one public web page over HTTPS and grades the security headers and cookies it sends:
//! Strict-Transport-Security, Content-Security-Policy, framing, MIME sniffing, referrer and
//! permissions policies, cookies, version disclosure and CORS, with cross origin isolation and
//! caching as information. Every check returns evidence (the header we saw) and, where something
//! is wrong, a fix. The grade comes from `kytheos_core::score`.
//!
//! Safety, following the domain check: the address is validated before any request (HTTPS only,
//! a public domain name, no IP address, port or credentials, see [`target`]); every name is
//! resolved first and refused when any of its addresses is private (see [`ip`]); redirects are
//! followed by this crate, at most [`fetch::MAX_REDIRECTS`], under the same rules for every hop,
//! and never to plain HTTP. Network use goes only through the `kytheos_core::net` traits, whose
//! host implementations cap body size and time. Cookie values are never kept or shown.

pub mod checks;
pub mod fetch;
pub mod ip;
pub mod target;

use fetch::{Fetched, Hop, Outcome, Stop};
use kytheos_core::net::{Http, Resolver};
use kytheos_core::{Check, Report, Severity, Status};
use serde::{Deserialize, Serialize};

pub use kytheos_core;
pub use target::{parse, Parsed, Target, TargetError};

pub const ENGINE_VERSION: &str = concat!("headers-check/", env!("CARGO_PKG_VERSION"));

/// The result of one check: the graded report and what was fetched.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeadersResult {
    pub report: Report,
    /// The address checked, normalised (always https).
    pub url: String,
    /// True when the visitor typed http://: the same address was checked over HTTPS instead.
    pub upgraded_from_http: bool,
    /// Redirects followed, in order.
    pub redirects: Vec<Hop>,
    /// The page whose headers were graded, when one was reached.
    pub final_url: Option<String>,
    /// Its HTTP status code.
    pub http_status: Option<u16>,
    /// Names of the cookies the page set (never their values).
    pub cookie_names: Vec<String>,
}

/// Run the check on an address already validated with [`parse`].
pub async fn check<R: Resolver, H: Http>(parsed: &Parsed, dns: &R, http: &H) -> HeadersResult {
    let fetched = fetch::fetch(&parsed.target, dns, http).await;
    build(parsed, fetched)
}

fn page_check(parsed: &Parsed, chain: &[Hop]) -> Check {
    let mut c = Check::new(
        "headers.page",
        "Page loaded over HTTPS",
        Status::Pass,
        Severity::Info,
        "",
    );
    if parsed.upgraded {
        c = c.evidence(
            "Address",
            "You entered http://. We check pages over HTTPS only, so the same address was loaded with https://.",
        );
    }
    for h in chain {
        c = c.evidence(
            checks::shown(&h.url),
            format!("HTTP {} to {}", h.status, h.location),
        );
    }
    c
}

/// Turn what was fetched into the report. Pure, so every outcome is testable without a network.
pub fn build(parsed: &Parsed, fetched: Fetched) -> HeadersResult {
    let subject = parsed.target.as_str().to_string();
    let Fetched { chain, outcome } = fetched;
    let mut page = page_check(parsed, &chain);
    let (checks, final_url, http_status, cookie_names) = match outcome {
        Outcome::Page { url, response } => {
            let ok = (200..300).contains(&response.status);
            page.status = if ok { Status::Pass } else { Status::Info };
            page.summary = if ok {
                format!(
                    "The page loaded over HTTPS with a valid certificate (HTTP {}).",
                    response.status
                )
            } else {
                format!(
                    "The page answered HTTP {} over HTTPS. Its headers are graded as sent; check the address if you expected a normal page.",
                    response.status
                )
            };
            page = page.evidence(
                checks::shown(url.as_str()),
                format!("HTTP {}", response.status),
            );
            let names = checks::parse_cookies(&response)
                .into_iter()
                .map(|c| c.name)
                .collect();
            let list = vec![
                page,
                checks::hsts(&response),
                checks::csp(&response),
                checks::csp_directives(&response),
                checks::framing(&response),
                checks::nosniff(&response),
                checks::referrer(&response),
                checks::permissions(&response),
                checks::cookies(&response),
                checks::disclosure(&response),
                checks::cors(&response),
                checks::cross_origin(&response),
                checks::cache(&response),
            ];
            (
                list,
                Some(url.as_str().to_string()),
                Some(response.status),
                names,
            )
        }
        Outcome::Stopped { url, why } => (stopped(page, &url, why), None, None, Vec::new()),
    };
    HeadersResult {
        report: Report::new(subject.clone(), "headers-check", ENGINE_VERSION, checks),
        url: subject,
        upgraded_from_http: parsed.upgraded,
        redirects: chain,
        final_url,
        http_status,
        cookie_names,
    }
}

/// The checks when no page was reached. Nothing is graded: every header check is `error`.
fn stopped(mut page: Check, url: &Target, why: Stop) -> Vec<Check> {
    let shown = checks::shown(url.as_str());
    let host = url.host().to_string();
    page.severity = Severity::High;
    let (status, summary, evidence, fix): (Status, String, String, Option<&str>) = match why {
        Stop::Dns(e) => (
            Status::Error,
            format!("We could not look up {host}, so the page was not loaded and nothing is graded."),
            format!("DNS: {e}"),
            None,
        ),
        Stop::NoAddress => (
            Status::Error,
            format!("{host} has no address in public DNS, so there is no page to check."),
            "No A or AAAA record".to_string(),
            None,
        ),
        Stop::Private(ip) => (
            Status::Error,
            format!("{host} points to a private or reserved address. Only public websites can be checked."),
            format!("Resolves to {ip}"),
            None,
        ),
        Stop::Request(e) => (
            Status::Error,
            "The page could not be loaded over HTTPS with a valid certificate, so nothing is graded.".to_string(),
            e.to_string(),
            Some("Serve the page over HTTPS with a valid, unexpired certificate for this exact name."),
        ),
        Stop::Downgrade { location } => (
            Status::Fail,
            "The page redirects to plain HTTP, which drops encryption for every visitor who follows it.".to_string(),
            format!("Redirects to {location}"),
            Some("Redirect only to https:// addresses, and send Strict-Transport-Security so browsers never use plain HTTP."),
        ),
        Stop::BadRedirect { location, why } => (
            Status::Error,
            format!("The page redirects somewhere we do not follow ({why}), so nothing is graded."),
            format!("Redirects to {location}"),
            None,
        ),
        Stop::TooManyRedirects => (
            Status::Error,
            format!("The page redirected more than {} times, so we stopped and nothing is graded.", fetch::MAX_REDIRECTS),
            format!("Last address tried: {shown}"),
            Some("Point the address straight at the final page, with at most one or two redirects."),
        ),
    };
    page.status = status;
    page.summary = summary;
    page = page.evidence(shown, evidence);
    if let Some(f) = fix {
        page = page.fix(f);
    }
    vec![
        page,
        Check::new(
            "headers.headers",
            "Security headers",
            Status::Error,
            Severity::Info,
            "Not assessed: no page was reached over HTTPS, so its headers could not be read.",
        ),
    ]
}

#[cfg(test)]
mod tests;

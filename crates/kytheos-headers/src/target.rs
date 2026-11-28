//! Validate the address a visitor types in, and every redirect target, before any request.
//!
//! The rules follow the domain check (`kytheos_domain::normalise`): only public domain names,
//! never IP addresses, single label names or internal suffixes. On top of that a URL may carry a
//! path and query, but no user name, password or port other than 443, and it is always requested
//! over HTTPS. A name that passes here is still resolved before it is fetched, and refused when
//! any of its addresses is private (see [`crate::ip`]).

use kytheos_domain::NameError;
use thiserror::Error;
use url::{Host, Url};

/// Longest address we accept, in characters.
pub const MAX_URL_CHARS: usize = 2048;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum TargetError {
    #[error("Enter a web address, for example https://example.com.")]
    Empty,
    #[error("That address is longer than {MAX_URL_CHARS} characters.")]
    TooLong,
    #[error("That does not look like a web address.")]
    NotAUrl,
    #[error("Only web pages can be checked. \"{0}:\" addresses are not supported.")]
    Scheme(String),
    #[error("Remove the user name or password from the address.")]
    Credentials,
    #[error(
        "Only the standard HTTPS port (443) can be checked. Remove the port from the address."
    )]
    Port,
    #[error("IP addresses are not supported. Enter a domain name.")]
    IpAddress,
    #[error("{0}")]
    Name(NameError),
}

/// A checked address: always `https`, a public style domain name, the default port, no
/// credentials and no fragment.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Target {
    url: Url,
    host: String,
}

impl Target {
    pub fn url(&self) -> &Url {
        &self.url
    }

    pub fn as_str(&self) -> &str {
        self.url.as_str()
    }

    /// The host in ASCII (punycode) lower case.
    pub fn host(&self) -> &str {
        &self.host
    }
}

/// What the visitor typed, normalised. `upgraded` is true when they typed `http://`: the check
/// asks for the same address over HTTPS instead, and never makes a plain HTTP request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Parsed {
    pub target: Target,
    pub upgraded: bool,
}

/// Parse what a person typed: a bare hostname (`example.com`), a hostname with a path, or a full
/// `https://` or `http://` address.
pub fn parse(input: &str) -> Result<Parsed, TargetError> {
    let s = input.trim();
    if s.is_empty() {
        return Err(TargetError::Empty);
    }
    if s.chars().count() > MAX_URL_CHARS {
        return Err(TargetError::TooLong);
    }
    if s.chars().any(|c| c.is_control() || c.is_whitespace()) {
        return Err(TargetError::NotAUrl);
    }
    let lower = s.to_ascii_lowercase();
    let candidate = match lower.split_once("://") {
        Some((scheme, _)) if scheme == "https" || scheme == "http" => s.to_string(),
        Some((scheme, _)) => return Err(TargetError::Scheme(scheme.to_string())),
        None => {
            // `mailto:x`, `javascript:x` and friends have a scheme without `//`.
            if let Some((scheme, _)) = lower.split_once(':') {
                let looks_like_scheme = !scheme.is_empty()
                    && scheme.chars().all(|c| c.is_ascii_alphabetic())
                    && !scheme.contains('.');
                let looks_like_port = lower
                    .split_once(':')
                    .map(|(_, rest)| rest.starts_with(|c: char| c.is_ascii_digit()))
                    .unwrap_or(false);
                if looks_like_scheme && !looks_like_port {
                    return Err(TargetError::Scheme(scheme.to_string()));
                }
            }
            format!("https://{s}")
        }
    };
    let url = Url::parse(&candidate).map_err(|_| TargetError::NotAUrl)?;
    let upgraded = url.scheme() == "http";
    let target = check_url(url, upgraded)?;
    Ok(Parsed { target, upgraded })
}

/// Validate a URL we are about to request: the typed address or a redirect target.
/// `upgrade` turns `http` into `https`; otherwise only `https` is accepted.
pub fn check_url(mut url: Url, upgrade: bool) -> Result<Target, TargetError> {
    match url.scheme() {
        "https" => {}
        "http" if upgrade => {
            // `Url` drops the default :80; any other port would be that port over TLS.
            if url.port().is_some() {
                return Err(TargetError::Port);
            }
            url.set_scheme("https").map_err(|_| TargetError::NotAUrl)?;
        }
        other => return Err(TargetError::Scheme(other.to_string())),
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(TargetError::Credentials);
    }
    // `Url` drops the default port, so any port left here is not 443.
    if url.port().is_some() {
        return Err(TargetError::Port);
    }
    let host = match url.host() {
        Some(Host::Domain(d)) => d.to_string(),
        Some(Host::Ipv4(_)) | Some(Host::Ipv6(_)) => return Err(TargetError::IpAddress),
        None => return Err(TargetError::NotAUrl),
    };
    // The WHATWG parser turns `0x7f.1`, `2130706433` and friends into IPv4 already; the domain
    // rules catch what is left (single labels, internal suffixes, numeric endings).
    let host = kytheos_domain::normalise(&host).map_err(|e| match e {
        NameError::IpAddress => TargetError::IpAddress,
        other => TargetError::Name(other),
    })?;
    // Use the normalised name (no trailing dot, lower case punycode) for the request too.
    url.set_host(Some(&host))
        .map_err(|_| TargetError::NotAUrl)?;
    url.set_fragment(None);
    if url.as_str().chars().count() > MAX_URL_CHARS {
        return Err(TargetError::TooLong);
    }
    Ok(Target { url, host })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ok(input: &str) -> String {
        match parse(input) {
            Ok(p) => p.target.as_str().to_string(),
            Err(e) => panic!("{input}: {e}"),
        }
    }

    #[test]
    fn accepts_hostnames_and_https_urls() {
        assert_eq!(ok("example.com"), "https://example.com/");
        assert_eq!(
            ok(" Example.COM/Path?q=1#top "),
            "https://example.com/Path?q=1"
        );
        assert_eq!(
            ok("https://www.example.com:443/a"),
            "https://www.example.com/a"
        );
        assert_eq!(ok("bücher.de"), "https://xn--bcher-kva.de/");
        assert_eq!(ok("example.com."), "https://example.com/");
    }

    #[test]
    fn upgrades_http_and_says_so() {
        let p = parse("http://example.com/login").unwrap_or_else(|e| panic!("{e}"));
        assert!(p.upgraded);
        assert_eq!(p.target.as_str(), "https://example.com/login");
        assert!(!parse("example.com").map(|p| p.upgraded).unwrap_or(true));
        assert!(parse("http://example.com:80/").is_ok());
        assert_eq!(parse("http://example.com:8080/"), Err(TargetError::Port));
    }

    #[test]
    fn refuses_ip_literals_in_every_spelling() {
        for input in [
            "127.0.0.1",
            "https://127.0.0.1/",
            "10.0.0.1",
            "https://192.168.1.1/admin",
            "https://169.254.169.254/latest/meta-data/",
            "https://[::1]/",
            "https://[fd00::1]/",
            "https://[::ffff:127.0.0.1]/",
            "https://2130706433/",
            "https://0x7f.0.0.1/",
            "https://0177.0.0.1/",
            "https://127.1/",
        ] {
            assert_eq!(parse(input), Err(TargetError::IpAddress), "{input}");
        }
    }

    #[test]
    fn refuses_localhost_and_internal_names() {
        assert!(matches!(
            parse("localhost"),
            Err(TargetError::Name(NameError::SingleLabel))
        ));
        assert!(matches!(
            parse("https://localhost/"),
            Err(TargetError::Name(NameError::SingleLabel))
        ));
        for input in [
            "https://app.localhost/",
            "printer.local",
            "https://intranet.corp/",
            "https://router.home.arpa/",
            "https://metadata.google.internal/",
        ] {
            assert!(
                matches!(parse(input), Err(TargetError::Name(NameError::Internal))),
                "{input}"
            );
        }
    }

    #[test]
    fn refuses_ports_credentials_and_other_schemes() {
        assert_eq!(parse("https://example.com:8443/"), Err(TargetError::Port));
        assert_eq!(parse("example.com:22"), Err(TargetError::Port));
        assert_eq!(
            parse("https://user:pw@example.com/"),
            Err(TargetError::Credentials)
        );
        assert_eq!(
            parse("ftp://example.com/"),
            Err(TargetError::Scheme("ftp".into()))
        );
        assert_eq!(
            parse("javascript:alert(1)"),
            Err(TargetError::Scheme("javascript".into()))
        );
        assert_eq!(
            parse("file:///etc/passwd"),
            Err(TargetError::Scheme("file".into()))
        );
        assert_eq!(parse(""), Err(TargetError::Empty));
        assert_eq!(parse("exa mple.com"), Err(TargetError::NotAUrl));
        assert_eq!(
            parse(&format!("example.com/{}", "a".repeat(MAX_URL_CHARS))),
            Err(TargetError::TooLong)
        );
    }

    #[test]
    fn redirect_targets_must_stay_on_https() {
        let next = |s: &str| check_url(Url::parse(s).unwrap_or_else(|e| panic!("{e}")), false);
        assert!(next("https://www.example.com/").is_ok());
        assert_eq!(
            next("http://www.example.com/"),
            Err(TargetError::Scheme("http".into()))
        );
        assert_eq!(next("https://10.1.2.3/"), Err(TargetError::IpAddress));
        assert!(next("https://localhost/").is_err());
    }
}

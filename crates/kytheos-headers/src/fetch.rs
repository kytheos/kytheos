//! Load the page once, following at most [`MAX_REDIRECTS`] redirects, with the same rules for
//! every hop: the address must pass [`crate::target::check_url`] (HTTPS only, a public style
//! name, no port or credentials) and every address the name resolves to must be public.
//!
//! The host carries the size and time caps (`Http` implementations cap the body and time out).
//! Redirects are never followed by the host: this module reads `Location` and decides.

use crate::ip;
use crate::target::{self, Target, TargetError};
use futures::future::join;
use kytheos_core::net::{Http, HttpResponse, NetError, RecordType, Resolver};
use serde::{Deserialize, Serialize};
use std::net::IpAddr;

/// Most redirects followed before we give up.
pub const MAX_REDIRECTS: usize = 5;

/// Sent as `Origin` so the CORS check can see whether the site trusts any origin it is shown.
/// It is a name we own; nothing is served there.
pub const PROBE_ORIGIN: &str = "https://origin-check.kytheos.com";

const ACCEPT: &str = "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8";

/// One redirect we followed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Hop {
    /// The address requested.
    pub url: String,
    pub status: u16,
    /// Where it pointed (the `Location` header, made absolute when it could be).
    pub location: String,
}

/// Why we stopped before reaching a page.
#[derive(Debug, PartialEq, Eq)]
pub enum Stop {
    /// The name could not be resolved.
    Dns(NetError),
    /// The name has no A or AAAA record.
    NoAddress,
    /// The name resolves to an address that is not public.
    Private(IpAddr),
    /// The request failed: no answer, TLS failure, timeout.
    Request(NetError),
    /// A redirect pointed somewhere we refuse to go.
    BadRedirect {
        location: String,
        why: TargetError,
    },
    /// A redirect pointed to plain `http://`.
    Downgrade {
        location: String,
    },
    TooManyRedirects,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The page we graded and the address it came from.
    Page { url: Target, response: HttpResponse },
    /// Where we stopped and why.
    Stopped { url: Target, why: Stop },
}

#[derive(Debug, PartialEq, Eq)]
pub struct Fetched {
    pub chain: Vec<Hop>,
    pub outcome: Outcome,
}

/// Every address of `host` must be public. DNS answers are re-checked on every hop.
async fn resolve<R: Resolver>(host: &str, dns: &R) -> Result<(), Stop> {
    let (a, aaaa) = join(
        dns.query(host, RecordType::A),
        dns.query(host, RecordType::Aaaa),
    )
    .await;
    let mut any = false;
    let mut failure = None;
    for answer in [a, aaaa] {
        match answer {
            Ok(ans) => {
                for record in &ans.records {
                    let Ok(ip) = record.trim().parse::<IpAddr>() else {
                        continue;
                    };
                    if !ip::is_public(ip) {
                        return Err(Stop::Private(ip));
                    }
                    any = true;
                }
            }
            Err(e) => failure = Some(e),
        }
    }
    match (any, failure) {
        (true, _) => Ok(()),
        (false, Some(e)) => Err(Stop::Dns(e)),
        (false, None) => Err(Stop::NoAddress),
    }
}

/// Load `start`, following redirects under the same rules.
pub async fn fetch<R: Resolver, H: Http>(start: &Target, dns: &R, http: &H) -> Fetched {
    let mut chain = Vec::new();
    let mut current = start.clone();
    loop {
        if let Err(why) = resolve(current.host(), dns).await {
            return Fetched {
                chain,
                outcome: Outcome::Stopped { url: current, why },
            };
        }
        let response = match http
            .get(
                current.as_str(),
                &[("accept", ACCEPT), ("origin", PROBE_ORIGIN)],
            )
            .await
        {
            Ok(r) => r,
            Err(e) => {
                return Fetched {
                    chain,
                    outcome: Outcome::Stopped {
                        url: current,
                        why: Stop::Request(e),
                    },
                }
            }
        };
        let location = matches!(response.status, 301 | 302 | 303 | 307 | 308)
            .then(|| response.header("location"))
            .flatten()
            .map(str::trim)
            .filter(|l| !l.is_empty());
        // A redirect without a Location is the page itself: browsers show it.
        let Some(location) = location else {
            return Fetched {
                chain,
                outcome: Outcome::Page {
                    url: current,
                    response,
                },
            };
        };
        let next = current.url().join(location);
        let shown = next
            .as_ref()
            .map(|u| u.as_str().to_string())
            .unwrap_or_else(|_| location.to_string());
        chain.push(Hop {
            url: current.as_str().to_string(),
            status: response.status,
            location: crate::checks::shown(&shown),
        });
        let next = match next {
            Ok(u) if u.scheme() == "http" => {
                return Fetched {
                    chain,
                    outcome: Outcome::Stopped {
                        url: current,
                        why: Stop::Downgrade { location: shown },
                    },
                }
            }
            Ok(u) => target::check_url(u, false),
            Err(_) => Err(TargetError::NotAUrl),
        };
        let next = match next {
            Ok(t) => t,
            Err(why) => {
                return Fetched {
                    chain,
                    outcome: Outcome::Stopped {
                        url: current,
                        why: Stop::BadRedirect {
                            location: shown,
                            why,
                        },
                    },
                }
            }
        };
        if chain.len() > MAX_REDIRECTS {
            return Fetched {
                chain,
                outcome: Outcome::Stopped {
                    url: current,
                    why: Stop::TooManyRedirects,
                },
            };
        }
        current = next;
    }
}

//! Kytheos Domain Security Check.
//!
//! Grades the email, DNS and web security of a domain using only public
//! information: DNS records and one HTTPS and one HTTP request to the site's
//! home page. It never scans ports or probes anything beyond that, so anyone
//! may check any domain.
//!
//! Every check returns evidence (the record or header we saw) and, where
//! something is wrong, a fix. The grade comes from `kytheos_core::score`.

pub mod headers;
pub mod name;
pub mod records;

use futures::future::join;
use kytheos_core::net::{DnsAnswer, DnsStatus, Http, HttpResponse, NetError, RecordType, Resolver};
use kytheos_core::{Check, Report, Severity, Status};
use records::{DmarcPolicy, MtaStsMode, SpfAll};

pub use name::{normalise, NameError};

pub const ENGINE_VERSION: &str = concat!("domain-check/", env!("CARGO_PKG_VERSION"));

const REF_SPF: &str = "https://www.rfc-editor.org/rfc/rfc7208";
const REF_DMARC: &str = "https://www.rfc-editor.org/rfc/rfc7489";
const REF_MTA_STS: &str = "https://www.rfc-editor.org/rfc/rfc8461";
const REF_TLS_RPT: &str = "https://www.rfc-editor.org/rfc/rfc8460";
const REF_CAA: &str = "https://www.rfc-editor.org/rfc/rfc8659";
const REF_DNSSEC: &str =
    "https://www.icann.org/resources/pages/dnssec-what-is-it-why-important-2019-03-05-en";
const REF_HSTS: &str = "https://www.rfc-editor.org/rfc/rfc6797";
const REF_HEADERS: &str = "https://owasp.org/www-project-secure-headers/";

/// SPF allows at most 10 DNS lookups across the whole evaluation (RFC 7208 section 4.6.4).
const SPF_LOOKUP_LIMIT: usize = 10;
/// Parent names tried when looking for an inherited DMARC policy.
const DMARC_WALK_LIMIT: usize = 5;

/// Common DKIM selectors we look for. DKIM keys cannot be listed, so a miss is not a failure.
const DKIM_SELECTORS: &[&str] = &[
    "google",
    "selector1",
    "selector2",
    "default",
    "k1",
    "s1",
    "dkim",
];

type Dns = Result<DnsAnswer, NetError>;

fn txt(answer: &Dns) -> Vec<String> {
    answer
        .as_ref()
        .map(|a| a.records.clone())
        .unwrap_or_default()
}

fn dns_error(id: &str, title: &str, source: &str, err: &NetError) -> Check {
    Check::new(
        id,
        title,
        Status::Error,
        Severity::Info,
        "We could not complete this lookup, so this check is not graded.",
    )
    .evidence(source, err.to_string())
}

/// Run the full check. `domain` must already be normalised with [`normalise`].
pub async fn check_domain<R: Resolver, H: Http>(domain: &str, dns: &R, http: &H) -> Report {
    let dmarc_name = format!("_dmarc.{domain}");
    let sts_name = format!("_mta-sts.{domain}");
    let rpt_name = format!("_smtp._tls.{domain}");

    // Independent lookups run concurrently.
    let ((mx, root_txt), (dmarc, (sts, (rpt, (caa, (a, aaaa)))))) = join(
        join(
            dns.query(domain, RecordType::Mx),
            dns.query(domain, RecordType::Txt),
        ),
        join(
            dns.query(&dmarc_name, RecordType::Txt),
            join(
                dns.query(&sts_name, RecordType::Txt),
                join(
                    dns.query(&rpt_name, RecordType::Txt),
                    join(
                        dns.query(domain, RecordType::Caa),
                        join(
                            dns.query(domain, RecordType::A),
                            dns.query(domain, RecordType::Aaaa),
                        ),
                    ),
                ),
            ),
        ),
    )
    .await;

    let address = addresses(&a, &aaaa);

    // With no MX record, SMTP delivers to the domain's own address (RFC 5321 section 5.1).
    let receives_mail = match &mx {
        Ok(m) if !m.records.is_empty() => m.records.iter().any(|r| !is_null_mx(r)),
        _ => matches!(address, Ok(true)),
    };

    let mut checks = vec![
        check_mx(domain, &mx, &address),
        check_spf(domain, &root_txt, dns).await,
        check_dmarc(domain, &dmarc_name, dmarc, dns).await,
    ];

    let sts_txt = txt(&sts).into_iter().find(|t| records::is_mta_sts_txt(t));
    let sts_policy = if sts_txt.is_some() {
        let url = format!("https://mta-sts.{domain}/.well-known/mta-sts.txt");
        Some((url.clone(), http.get(&url, &[]).await))
    } else {
        None
    };
    checks.push(match &sts {
        Err(e) => dns_error("email.mta_sts", "MTA-STS", &format!("TXT {sts_name}"), e),
        Ok(_) => check_mta_sts(&sts_name, receives_mail, sts_txt, sts_policy),
    });
    checks.push(check_tls_rpt(&rpt_name, receives_mail, &rpt));
    checks.push(check_dkim(domain, dns).await);
    checks.push(check_dnssec(domain, if a.is_ok() { &a } else { &aaaa }));
    checks.push(check_caa(domain, &caa));

    let has_website = match &address {
        Ok(has) => *has,
        Err(e) => {
            checks.push(dns_error(
                "web.https",
                "HTTPS",
                &format!("A and AAAA {domain}"),
                e,
            ));
            return Report::new(domain, "domain-check", ENGINE_VERSION, checks);
        }
    };
    let https_url = format!("https://{domain}/");
    let http_url = format!("http://{domain}/");
    let (https, plain) = if has_website {
        let (s, p) = join(http.get(&https_url, &[]), http.get(&http_url, &[])).await;
        (Some(s), Some(p))
    } else {
        (None, None)
    };
    checks.extend(check_web(&https_url, &http_url, https, plain));

    Report::new(domain, "domain-check", ENGINE_VERSION, checks)
}

/// Whether the domain has an IPv4 or IPv6 address. An error only when neither
/// answer lets us say so: both failed, or one failed and the other was empty.
fn addresses(a: &Dns, aaaa: &Dns) -> Result<bool, NetError> {
    fn has(d: &Dns) -> Result<bool, &NetError> {
        d.as_ref().map(|x| !x.records.is_empty())
    }
    match (has(a), has(aaaa)) {
        (Ok(true), _) | (_, Ok(true)) => Ok(true),
        (Ok(false), Ok(false)) => Ok(false),
        (Err(e), _) | (_, Err(e)) => Err(e.clone()),
    }
}

fn is_null_mx(record: &str) -> bool {
    // RFC 7505 null MX: "0 ."
    let parts: Vec<&str> = record.split_whitespace().collect();
    parts.len() == 2 && parts[1] == "."
}

fn check_mx(domain: &str, mx: &Dns, address: &Result<bool, NetError>) -> Check {
    let id = "email.mx";
    let title = "Mail servers";
    let source = format!("MX {domain}");
    match mx {
        Err(e) => dns_error(id, title, &source, e),
        Ok(a) if a.records.is_empty() && matches!(address, Ok(true)) => Check::new(
            id,
            title,
            Status::Info,
            Severity::Info,
            "There is no MX record, so mail for this domain is delivered to its own address (implicit MX). Publish a null MX record (0 .) if the domain should not receive email.",
        )
        .evidence(source, "No MX records; the domain has an address record"),
        Ok(a) if a.records.is_empty() => Check::new(
            id,
            title,
            Status::Info,
            Severity::Info,
            "This domain does not receive email. Its SPF and DMARC records still matter, because they stop others sending as it.",
        )
        .evidence(source, "No MX records"),
        Ok(a) if a.records.iter().all(|r| is_null_mx(r)) => Check::new(
            id,
            title,
            Status::Pass,
            Severity::Info,
            "The domain publishes a null MX record, stating clearly that it does not receive email.",
        )
        .evidence(source, a.records.join(", ")),
        Ok(a) => Check::new(
            id,
            title,
            Status::Info,
            Severity::Info,
            format!("The domain receives email through {} mail server record(s).", a.records.len()),
        )
        .evidence(source, a.records.join(", ")),
    }
}

/// Result of following an SPF record's include and redirect targets.
enum SpfWalk {
    /// Total DNS lookups the full evaluation needs (stops counting just past the limit).
    Lookups(usize),
    /// A target has no SPF record, which receivers treat as a permanent error.
    Broken(String),
    /// A lookup failed, so the total is unknown.
    Failed(String, NetError),
}

/// Count lookups across nested include and redirect targets, breadth first.
/// Targets with macros (`%{...}`) cannot be resolved without a message, so only their own lookup counts.
async fn walk_spf<R: Resolver>(root: &records::Spf, dns: &R) -> SpfWalk {
    let targets = |s: &records::Spf| {
        s.includes
            .iter()
            .chain(s.redirect.iter())
            .filter(|t| !t.contains('%'))
            .cloned()
            .collect::<Vec<_>>()
    };
    let mut total = root.lookups;
    let mut queue: std::collections::VecDeque<String> = targets(root).into();
    while let Some(target) = queue.pop_front() {
        if total > SPF_LOOKUP_LIMIT {
            break;
        }
        let answer = match dns.query(&target, RecordType::Txt).await {
            Ok(a) => a,
            Err(e) => return SpfWalk::Failed(target, e),
        };
        let found: Vec<&String> = answer
            .records
            .iter()
            .filter(|t| records::is_spf(t))
            .collect();
        let [one] = found.as_slice() else {
            return SpfWalk::Broken(target);
        };
        let nested = records::parse_spf(one);
        total += nested.lookups;
        queue.extend(targets(&nested));
    }
    SpfWalk::Lookups(total)
}

async fn check_spf<R: Resolver>(domain: &str, root_txt: &Dns, dns: &R) -> Check {
    let id = "email.spf";
    let title = "SPF record";
    let source = format!("TXT {domain}");
    let answer = match root_txt {
        Err(e) => return dns_error(id, title, &source, e),
        Ok(a) => a,
    };
    let spf: Vec<&String> = answer
        .records
        .iter()
        .filter(|t| records::is_spf(t))
        .collect();
    match spf.as_slice() {
        [] => Check::new(
            id,
            title,
            Status::Fail,
            Severity::High,
            "There is no SPF record, so receiving servers cannot tell which servers may send email as this domain.",
        )
        .evidence(source, "No record starting with v=spf1")
        .fix("Publish one TXT record listing your mail senders, ending in -all, for example: v=spf1 include:_spf.google.com -all")
        .reference(REF_SPF),
        [one] => {
            let s = records::parse_spf(one);
            let base = |status, severity, summary: String| {
                Check::new(id, title, status, severity, summary)
                    .evidence(source.clone(), (*one).clone())
                    .reference(REF_SPF)
            };
            if s.all == SpfAll::Pass {
                return base(
                    Status::Fail,
                    Severity::Critical,
                    "The record ends in +all, which allows any server in the world to send email as this domain.".into(),
                )
                .fix("Change +all to -all.");
            }
            match walk_spf(&s, dns).await {
                SpfWalk::Failed(target, e) => {
                    return dns_error(id, title, &format!("TXT {target} (SPF include)"), &e);
                }
                SpfWalk::Broken(target) => {
                    return base(
                        Status::Fail,
                        Severity::High,
                        format!("The record includes {target}, which has no single valid SPF record, so receivers treat SPF as an error."),
                    )
                    .evidence(format!("TXT {target}"), "No single record starting with v=spf1")
                    .fix(format!("Remove include:{target} or ask that sender for the correct include name."));
                }
                SpfWalk::Lookups(n) if n > SPF_LOOKUP_LIMIT => {
                    return base(
                        Status::Fail,
                        Severity::High,
                        format!("Evaluating the record, including nested includes, needs more than {SPF_LOOKUP_LIMIT} DNS lookups, so receivers treat it as an error."),
                    )
                    .evidence(format!("TXT {domain} and its includes"), format!("More than {SPF_LOOKUP_LIMIT} lookups"))
                    .fix("Remove senders you no longer use or replace include: entries with ip4: and ip6: ranges to stay within 10 lookups.");
                }
                SpfWalk::Lookups(_) => {}
            }
            match s.all {
                SpfAll::Missing if s.redirect.is_none() => base(
                    Status::Warn,
                    Severity::Medium,
                    "The record does not end with an all rule, so mail from unlisted servers is not rejected.".into(),
                )
                .fix("End the record with -all."),
                SpfAll::Neutral => base(
                    Status::Warn,
                    Severity::Medium,
                    "The record ends in ?all, which gives no instruction about unlisted servers.".into(),
                )
                .fix("Change ?all to -all once every legitimate sender is listed."),
                _ if s.uses_ptr => base(
                    Status::Warn,
                    Severity::Low,
                    "The record uses the ptr mechanism, which is deprecated and unreliable.".into(),
                )
                .fix("Replace ptr with ip4:, ip6: or include: entries."),
                SpfAll::SoftFail => base(
                    Status::Pass,
                    Severity::High,
                    "An SPF record is in place and marks mail from unlisted servers as suspicious (~all). With DMARC at quarantine or reject this is sufficient.".into(),
                ),
                _ => base(
                    Status::Pass,
                    Severity::High,
                    "An SPF record is in place and tells receivers to reject mail from unlisted servers.".into(),
                ),
            }
        }
        _ => Check::new(
            id,
            title,
            Status::Fail,
            Severity::High,
            format!("There are {} SPF records. Only one is allowed, so receivers treat SPF as broken.", spf.len()),
        )
        .evidence(source, spf.iter().map(|s| s.as_str()).collect::<Vec<_>>().join(" | "))
        .fix("Merge them into a single TXT record that starts with v=spf1.")
        .reference(REF_SPF),
    }
}

/// DMARC records in an answer.
fn dmarc_records(answer: &DnsAnswer) -> Vec<String> {
    answer
        .records
        .iter()
        .filter(|t| records::is_dmarc(t))
        .cloned()
        .collect()
}

/// Find the DMARC records that apply to `domain`: its own `_dmarc` name first,
/// then parent names (the DMARC tree walk), so a subdomain inherits its
/// organisation's policy. Returns the name where records were found.
async fn find_dmarc<R: Resolver>(
    domain: &str,
    own_name: &str,
    own: Dns,
    dns: &R,
) -> Result<(String, Vec<String>), (String, NetError)> {
    let own = own.map_err(|e| (own_name.to_string(), e))?;
    let found = dmarc_records(&own);
    if !found.is_empty() {
        return Ok((own_name.to_string(), found));
    }
    let labels: Vec<&str> = domain.split('.').collect();
    // Parents with at least two labels, nearest first.
    for start in (1..labels.len().saturating_sub(1)).take(DMARC_WALK_LIMIT) {
        let name = format!("_dmarc.{}", labels[start..].join("."));
        let answer = dns
            .query(&name, RecordType::Txt)
            .await
            .map_err(|e| (name.clone(), e))?;
        let found = dmarc_records(&answer);
        if !found.is_empty() {
            return Ok((name, found));
        }
    }
    Ok((own_name.to_string(), Vec::new()))
}

async fn check_dmarc<R: Resolver>(domain: &str, own_name: &str, own: Dns, dns: &R) -> Check {
    let id = "email.dmarc";
    let title = "DMARC policy";
    let (name, found) = match find_dmarc(domain, own_name, own, dns).await {
        Ok(x) => x,
        Err((name, e)) => return dns_error(id, title, &format!("TXT {name}"), &e),
    };
    let inherited = name != own_name;
    let source = format!("TXT {name}");
    if found.len() > 1 {
        return Check::new(
            id,
            title,
            Status::Fail,
            Severity::High,
            format!("There are {} DMARC records. Receivers ignore DMARC when more than one exists, so no policy applies.", found.len()),
        )
        .evidence(source, found.join(" | "))
        .fix(format!("Keep a single TXT record starting with v=DMARC1 at {name}."))
        .reference(REF_DMARC);
    }
    let name = own_name;
    let Some(record) = found.first() else {
        return Check::new(
            id,
            title,
            Status::Fail,
            Severity::High,
            "There is no DMARC policy, so receivers are not told what to do with email that fails SPF and DKIM. This makes the domain easy to impersonate.",
        )
        .evidence(source, "No record starting with v=DMARC1")
        .fix(format!(
            "Publish a TXT record at {name}: start with v=DMARC1; p=none; rua=mailto:dmarc@your-domain to collect reports, then move to p=quarantine and p=reject."
        ))
        .reference(REF_DMARC);
    };
    let d = records::parse_dmarc(record);
    let base = |status, severity, summary: &str| {
        let summary = if inherited {
            format!("{summary} This policy is inherited from the parent domain.")
        } else {
            summary.to_string()
        };
        Check::new(id, title, status, severity, summary)
            .evidence(source.clone(), record.clone())
            .reference(REF_DMARC)
    };
    // A subdomain gets the parent's sp= policy when one is set.
    let policy = if inherited {
        d.subdomain_policy.or(d.policy)
    } else {
        d.policy
    };
    match policy {
        None => base(Status::Fail, Severity::High, "The DMARC record has no valid p= policy, so it is ignored.")
            .fix("Add p=none, p=quarantine or p=reject."),
        Some(DmarcPolicy::None) => base(
            Status::Warn,
            Severity::High,
            "DMARC is in monitoring mode (p=none). Spoofed email is reported but still delivered.",
        )
        .fix("Once reports show all legitimate senders pass, change p=none to p=quarantine, then p=reject."),
        Some(_) if d.pct < 100 => base(
            Status::Warn,
            Severity::Medium,
            "DMARC is enforced for only part of the mail (pct below 100).",
        )
        .fix("Raise pct to 100 or remove the pct tag."),
        Some(_) if !d.has_rua => base(
            Status::Warn,
            Severity::Low,
            "DMARC is enforced but no report address (rua) is set, so you cannot see who sends as your domain.",
        )
        .fix("Add rua=mailto:an address that collects reports."),
        Some(DmarcPolicy::Quarantine) => base(
            Status::Pass,
            Severity::High,
            "DMARC is enforced: failing email goes to spam (p=quarantine).",
        ),
        Some(DmarcPolicy::Reject) => base(
            Status::Pass,
            Severity::High,
            "DMARC is fully enforced: failing email is rejected (p=reject).",
        ),
    }
}

fn check_mta_sts(
    name: &str,
    receives_mail: bool,
    txt_record: Option<String>,
    policy: Option<(String, Result<HttpResponse, NetError>)>,
) -> Check {
    let id = "email.mta_sts";
    let title = "MTA-STS";
    let source = format!("TXT {name}");
    let Some(record) = txt_record else {
        let (status, severity, summary) = if receives_mail {
            (
                Status::Warn,
                Severity::Low,
                "MTA-STS is not set up, so mail sent to you can be downgraded to unencrypted delivery by an attacker on the network.",
            )
        } else {
            (
                Status::Info,
                Severity::Info,
                "MTA-STS is not set up. It only matters for domains that receive email.",
            )
        };
        return Check::new(id, title, status, severity, summary)
            .evidence(source, "No record starting with v=STSv1")
            .fix("Publish an MTA-STS policy file and the _mta-sts TXT record, starting in testing mode.")
            .reference(REF_MTA_STS);
    };
    let base = Check::new(id, title, Status::Info, Severity::Low, "").evidence(source, record);
    match policy {
        Some((url, Ok(resp))) if resp.status == 200 => {
            let mode = records::parse_mta_sts_policy(&resp.body);
            let with = |c: Check, status, summary: &str| Check {
                status,
                summary: summary.into(),
                ..c
            }
            .evidence(url.clone(), resp.body.lines().take(4).collect::<Vec<_>>().join("; "))
            .reference(REF_MTA_STS);
            match mode {
                Some(MtaStsMode::Enforce) => with(base, Status::Pass, "MTA-STS is enforced: mail to you must use verified encryption."),
                Some(MtaStsMode::Testing) => with(base, Status::Warn, "MTA-STS is in testing mode, so failures are reported but not blocked.")
                    .fix("Switch the policy to mode: enforce once TLS reports are clean."),
                Some(MtaStsMode::None) => with(base, Status::Warn, "The MTA-STS policy is set to mode: none.")
                    .fix("Set mode: enforce."),
                None => with(base, Status::Fail, "The MTA-STS policy file is not valid.")
                    .fix("The file needs version: STSv1, a mode, mx lines and max_age."),
            }
        }
        Some((url, Ok(resp))) => Check {
            status: Status::Fail,
            summary: "The _mta-sts record exists but the policy file could not be loaded.".into(),
            ..base
        }
        .evidence(url, format!("HTTP {}", resp.status))
        .fix("Serve the policy at https://mta-sts.<domain>/.well-known/mta-sts.txt with a valid certificate.")
        .reference(REF_MTA_STS),
        Some((url, Err(e))) => Check {
            status: Status::Fail,
            summary: "The _mta-sts record exists but the policy file could not be loaded over HTTPS.".into(),
            ..base
        }
        .evidence(url, e.to_string())
        .fix("Serve the policy at https://mta-sts.<domain>/.well-known/mta-sts.txt with a valid certificate.")
        .reference(REF_MTA_STS),
        None => base,
    }
}

fn check_tls_rpt(name: &str, receives_mail: bool, rpt: &Dns) -> Check {
    let id = "email.tls_rpt";
    let title = "TLS reporting";
    let source = format!("TXT {name}");
    if let Err(e) = rpt {
        return dns_error(id, title, &source, e);
    }
    match txt(rpt).into_iter().find(|t| records::is_tls_rpt(t)) {
        Some(r) => Check::new(
            id,
            title,
            Status::Pass,
            Severity::Low,
            "TLS reporting is set up, so you receive reports about failed encrypted deliveries.",
        )
        .evidence(source, r)
        .reference(REF_TLS_RPT),
        None => Check::new(
            id,
            title,
            if receives_mail {
                Status::Warn
            } else {
                Status::Info
            },
            if receives_mail {
                Severity::Low
            } else {
                Severity::Info
            },
            "TLS reporting (TLS-RPT) is not set up.",
        )
        .evidence(source, "No record starting with v=TLSRPTv1")
        .fix(format!(
            "Publish a TXT record at {name}: v=TLSRPTv1; rua=mailto:an address for reports."
        ))
        .reference(REF_TLS_RPT),
    }
}

async fn check_dkim<R: Resolver>(domain: &str, dns: &R) -> Check {
    let id = "email.dkim";
    let title = "DKIM keys";
    let names: Vec<String> = DKIM_SELECTORS
        .iter()
        .map(|s| format!("{s}._domainkey.{domain}"))
        .collect();
    let lookups =
        futures::future::join_all(names.iter().map(|n| dns.query(n, RecordType::Txt))).await;
    if let Some(Err(e)) = lookups.iter().find(|r| r.is_err()) {
        if lookups.iter().all(|r| r.is_err()) {
            return dns_error(id, title, "TXT <selector>._domainkey", e);
        }
    }
    let found: Vec<(&String, String)> = names
        .iter()
        .zip(lookups)
        .filter_map(|(n, r)| {
            r.ok()?
                .records
                .into_iter()
                .find(|t| t.to_ascii_lowercase().contains("p="))
                .map(|t| (n, t))
        })
        .collect();
    if let Some((name, record)) = found.first() {
        let short: String = record.chars().take(80).collect();
        Check::new(
            id,
            title,
            Status::Pass,
            Severity::Info,
            format!(
                "Found {} DKIM key(s) at common selector names.",
                found.len()
            ),
        )
        .evidence(format!("TXT {name}"), short)
    } else {
        Check::new(
            id,
            title,
            Status::Info,
            Severity::Info,
            "No DKIM key was found at common selector names. DKIM keys can use any name, so this is not a failure; check your mail provider's settings.",
        )
        .evidence("TXT <selector>._domainkey", DKIM_SELECTORS.join(", "))
    }
}

fn check_dnssec(domain: &str, a: &Dns) -> Check {
    let id = "dns.dnssec";
    let title = "DNSSEC";
    let source = format!("A {domain} (validating resolver)");
    match a {
        Err(e) => dns_error(id, title, &source, e),
        Ok(ans) if ans.status == DnsStatus::NxDomain => Check::new(id, title, Status::Info, Severity::Info, "The domain has no address record to validate.")
            .evidence(source, "NXDOMAIN"),
        Ok(ans) if ans.authenticated => Check::new(id, title, Status::Pass, Severity::Medium, "DNSSEC is on: answers for this domain are signed and validated.")
            .evidence(source, "Authenticated data (AD) flag set")
            .reference(REF_DNSSEC),
        Ok(_) => Check::new(
            id,
            title,
            Status::Warn,
            Severity::Medium,
            "DNSSEC is not enabled, so DNS answers for this domain can be forged on the way to a user.",
        )
        .evidence(source, "Authenticated data (AD) flag not set")
        .fix("Turn on DNSSEC at your DNS provider and add the DS record at your registrar.")
        .reference(REF_DNSSEC),
    }
}

fn check_caa(domain: &str, caa: &Dns) -> Check {
    let id = "dns.caa";
    let title = "Certificate authority rules (CAA)";
    let source = format!("CAA {domain}");
    match caa {
        Err(e) => dns_error(id, title, &source, e),
        Ok(a) if a.records.is_empty() => Check::new(
            id,
            title,
            Status::Warn,
            Severity::Low,
            "No CAA record, so any certificate authority may issue certificates for this domain.",
        )
        .evidence(source, "No CAA records")
        .fix("Publish CAA records naming only the certificate authorities you use, for example: 0 issue \"letsencrypt.org\"")
        .reference(REF_CAA),
        Ok(a) => Check::new(id, title, Status::Pass, Severity::Low, "CAA records limit which certificate authorities may issue certificates.")
            .evidence(source, a.records.join(", "))
            .reference(REF_CAA),
    }
}

fn check_web(
    https_url: &str,
    http_url: &str,
    https: Option<Result<HttpResponse, NetError>>,
    plain: Option<Result<HttpResponse, NetError>>,
) -> Vec<Check> {
    let Some(https) = https else {
        return vec![Check::new(
            "web.https",
            "HTTPS",
            Status::Info,
            Severity::Info,
            "The domain has no address record, so there is no website to check.",
        )];
    };
    let resp = match https {
        Err(e) => {
            return vec![Check::new(
            "web.https",
            "HTTPS",
            Status::Fail,
            Severity::High,
            "The website could not be loaded over HTTPS with a valid certificate.",
        )
        .evidence(https_url, e.to_string())
        .fix(
            "Serve the site over HTTPS with a valid, unexpired certificate for this exact name.",
        )]
        }
        Ok(r) => r,
    };
    let mut out = vec![Check::new(
        "web.https",
        "HTTPS",
        Status::Pass,
        Severity::High,
        "The website loads over HTTPS with a valid certificate.",
    )
    .evidence(https_url, format!("HTTP {}", resp.status))];

    out.push(match plain {
        Some(Ok(p))
            if (300..400).contains(&p.status)
                && p.header("location")
                    .is_some_and(|l| l.to_ascii_lowercase().starts_with("https://")) =>
        {
            Check::new(
                "web.redirect",
                "HTTP to HTTPS redirect",
                Status::Pass,
                Severity::Medium,
                "Plain HTTP visitors are redirected to HTTPS.",
            )
            .evidence(
                http_url,
                format!(
                    "HTTP {} to {}",
                    p.status,
                    p.header("location").unwrap_or_default()
                ),
            )
        }
        Some(Ok(p)) => Check::new(
            "web.redirect",
            "HTTP to HTTPS redirect",
            Status::Warn,
            Severity::Medium,
            "Plain HTTP is served without redirecting to HTTPS.",
        )
        .evidence(http_url, format!("HTTP {}", p.status))
        .fix("Redirect every http:// request to https:// with a 301."),
        _ => Check::new(
            "web.redirect",
            "HTTP to HTTPS redirect",
            Status::Info,
            Severity::Info,
            "Port 80 did not answer, so plain HTTP is not served.",
        )
        .evidence(http_url, "No response"),
    });

    let hsts = resp.header("strict-transport-security");
    out.push(match hsts.map(parse_max_age) {
        Some(Some(age)) if age >= 15_552_000 => Check::new(
            "web.hsts",
            "Strict Transport Security",
            Status::Pass,
            Severity::Medium,
            "Browsers are told to use HTTPS only for this site for at least six months.",
        )
        .evidence(https_url, hsts.unwrap_or_default().to_string())
        .reference(REF_HSTS),
        Some(_) => Check::new(
            "web.hsts",
            "Strict Transport Security",
            Status::Warn,
            Severity::Low,
            "HSTS is set with a short or invalid max-age.",
        )
        .evidence(https_url, hsts.unwrap_or_default().to_string())
        .fix("Set Strict-Transport-Security: max-age=31536000; includeSubDomains")
        .reference(REF_HSTS),
        None => Check::new(
            "web.hsts",
            "Strict Transport Security",
            Status::Warn,
            Severity::Medium,
            "HSTS is not set, so the first visit can be downgraded to HTTP by an attacker.",
        )
        .evidence(https_url, "No Strict-Transport-Security header")
        .fix("Add Strict-Transport-Security: max-age=31536000; includeSubDomains")
        .reference(REF_HSTS),
    });

    let csp = resp.header("content-security-policy");
    out.push(match csp {
        Some(v) => {
            let weak = headers::script_weaknesses(v);
            let c = Check::new(
                "web.csp",
                "Content Security Policy",
                if weak.is_empty() { Status::Pass } else { Status::Warn },
                Severity::Medium,
                if weak.is_empty() {
                    "A Content Security Policy limits where scripts can load from.".to_string()
                } else {
                    format!(
                        "A Content Security Policy is set but does not limit scripts well: {}.",
                        weak.join("; ")
                    )
                },
            )
            .evidence(https_url, v.chars().take(160).collect::<String>())
            .reference(REF_HEADERS);
            if weak.is_empty() {
                c
            } else {
                c.fix("Set script-src to nonces with 'strict-dynamic' (or 'self' and named hosts), without 'unsafe-inline', 'unsafe-eval' or wildcards.")
            }
        }
        None => Check::new("web.csp", "Content Security Policy", Status::Warn, Severity::Medium, "No Content Security Policy, so injected scripts run without restriction.")
            .evidence(https_url, "No Content-Security-Policy header")
            .fix("Add a Content-Security-Policy, starting with default-src 'self' and a script-src with nonces.")
            .reference(REF_HEADERS),
    });

    let nosniff = resp
        .header("x-content-type-options")
        .is_some_and(|v| v.eq_ignore_ascii_case("nosniff"));
    out.push(
        Check::new(
            "web.nosniff",
            "MIME sniffing protection",
            if nosniff { Status::Pass } else { Status::Warn },
            Severity::Low,
            if nosniff {
                "Browsers are told not to guess content types."
            } else {
                "X-Content-Type-Options: nosniff is not set."
            },
        )
        .evidence(
            https_url,
            resp.header("x-content-type-options")
                .unwrap_or("Not set")
                .to_string(),
        )
        .reference(REF_HEADERS),
    );
    if !nosniff {
        if let Some(last) = out.last_mut() {
            last.fix = Some("Add X-Content-Type-Options: nosniff".into());
        }
    }

    let xfo = resp.header("x-frame-options");
    // Browsers follow CSP frame-ancestors over X-Frame-Options when both are set.
    let ancestors = csp.and_then(|v| headers::directive(v, "frame-ancestors"));
    let frame_ok = match &ancestors {
        Some(sources) => headers::frame_ancestors_restrictive(sources),
        None => xfo.is_some_and(|v| {
            let v = v.trim().to_ascii_lowercase();
            v == "deny" || v == "sameorigin"
        }),
    };
    let framing_evidence = match &ancestors {
        Some(sources) => format!("frame-ancestors {}", sources.join(" ")),
        None => xfo
            .map(|v| format!("X-Frame-Options: {v}"))
            .unwrap_or_else(|| "No X-Frame-Options; no frame-ancestors".into()),
    };
    out.push(
        Check::new(
            "web.framing",
            "Clickjacking protection",
            if frame_ok { Status::Pass } else { Status::Warn },
            Severity::Low,
            if frame_ok {
                "Other sites cannot frame this site."
            } else {
                "Other sites can load this site in a frame, which allows clickjacking."
            },
        )
        .evidence(https_url, framing_evidence)
        .reference(REF_HEADERS),
    );
    if !frame_ok {
        if let Some(last) = out.last_mut() {
            last.fix = Some(
                "Add Content-Security-Policy: frame-ancestors 'none' (or X-Frame-Options: DENY)."
                    .into(),
            );
        }
    }

    let referrer = resp.header("referrer-policy");
    out.push(
        Check::new(
            "web.referrer",
            "Referrer policy",
            if referrer.is_some() {
                Status::Pass
            } else {
                Status::Info
            },
            Severity::Low,
            if referrer.is_some() {
                "A referrer policy limits what other sites learn from your URLs."
            } else {
                "No referrer policy is set; browsers use their default."
            },
        )
        .evidence(https_url, referrer.unwrap_or("Not set").to_string())
        .reference(REF_HEADERS),
    );
    out
}

fn parse_max_age(header: &str) -> Option<u64> {
    header.split(';').find_map(|part| {
        let (k, v) = part.trim().split_once('=')?;
        if k.trim().eq_ignore_ascii_case("max-age") {
            v.trim().trim_matches('"').parse().ok()
        } else {
            None
        }
    })
}

#[cfg(test)]
mod tests;

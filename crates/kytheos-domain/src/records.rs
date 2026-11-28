//! Parsers for the email security records: SPF (RFC 7208), DMARC (RFC 7489),
//! MTA-STS (RFC 8461) and TLS-RPT (RFC 8460). Pure functions, no I/O.

/// The final `all` mechanism of an SPF record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpfAll {
    /// `-all`: reject mail from anywhere else.
    Fail,
    /// `~all`: accept but mark as suspicious.
    SoftFail,
    /// `?all`: no opinion.
    Neutral,
    /// `+all` or `all`: anyone may send as this domain.
    Pass,
    /// No `all` mechanism and no redirect.
    Missing,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Spf {
    pub all: SpfAll,
    /// Mechanisms that cost a DNS lookup at the top level (include, a, mx, ptr, exists, redirect).
    pub lookups: usize,
    pub uses_ptr: bool,
    pub redirect: Option<String>,
    /// Targets of `include:` mechanisms, in order.
    pub includes: Vec<String>,
}

pub fn is_spf(txt: &str) -> bool {
    let t = txt.trim().to_ascii_lowercase();
    t == "v=spf1" || t.starts_with("v=spf1 ")
}

pub fn parse_spf(record: &str) -> Spf {
    let mut all = SpfAll::Missing;
    let mut lookups = 0;
    let mut uses_ptr = false;
    let mut redirect = None;
    let mut includes = Vec::new();
    for term in record.split_whitespace().skip(1) {
        let t = term.to_ascii_lowercase();
        let (qualifier, mech) = match t.chars().next() {
            Some(q @ ('+' | '-' | '~' | '?')) => (q, &t[1..]),
            _ => ('+', t.as_str()),
        };
        let name = mech.split([':', '/', '=']).next().unwrap_or_default();
        match name {
            "all" => {
                all = match qualifier {
                    '-' => SpfAll::Fail,
                    '~' => SpfAll::SoftFail,
                    '?' => SpfAll::Neutral,
                    _ => SpfAll::Pass,
                }
            }
            "include" => {
                lookups += 1;
                if let Some((_, target)) = mech.split_once(':') {
                    includes.push(target.to_string());
                }
            }
            "a" | "mx" | "exists" => lookups += 1,
            "ptr" => {
                lookups += 1;
                uses_ptr = true;
            }
            "redirect" => {
                lookups += 1;
                redirect = mech.split_once('=').map(|(_, v)| v.to_string());
            }
            _ => {}
        }
    }
    Spf {
        all,
        lookups,
        uses_ptr,
        redirect,
        includes,
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DmarcPolicy {
    None,
    Quarantine,
    Reject,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Dmarc {
    pub policy: Option<DmarcPolicy>,
    pub subdomain_policy: Option<DmarcPolicy>,
    pub pct: u8,
    pub has_rua: bool,
}

pub fn is_dmarc(txt: &str) -> bool {
    txt.trim()
        .to_ascii_lowercase()
        .replace(' ', "")
        .starts_with("v=dmarc1")
}

fn tags(record: &str) -> impl Iterator<Item = (String, String)> + '_ {
    record.split(';').filter_map(|part| {
        let (k, v) = part.split_once('=')?;
        Some((k.trim().to_ascii_lowercase(), v.trim().to_string()))
    })
}

fn policy(v: &str) -> Option<DmarcPolicy> {
    match v.to_ascii_lowercase().as_str() {
        "none" => Some(DmarcPolicy::None),
        "quarantine" => Some(DmarcPolicy::Quarantine),
        "reject" => Some(DmarcPolicy::Reject),
        _ => None,
    }
}

pub fn parse_dmarc(record: &str) -> Dmarc {
    let mut d = Dmarc {
        policy: None,
        subdomain_policy: None,
        pct: 100,
        has_rua: false,
    };
    for (k, v) in tags(record) {
        match k.as_str() {
            "p" => d.policy = policy(&v),
            "sp" => d.subdomain_policy = policy(&v),
            "pct" => d.pct = v.parse::<u8>().map(|p| p.min(100)).unwrap_or(100),
            "rua" => d.has_rua = !v.is_empty(),
            _ => {}
        }
    }
    d
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MtaStsMode {
    Enforce,
    Testing,
    None,
}

pub fn is_mta_sts_txt(txt: &str) -> bool {
    txt.trim()
        .to_ascii_lowercase()
        .replace(' ', "")
        .starts_with("v=stsv1")
}

/// Parse the policy file at `https://mta-sts.<domain>/.well-known/mta-sts.txt`.
///
/// Returns `None` unless the policy is valid (RFC 8461 section 3.2): version
/// STSv1, a known mode, a numeric max_age, and at least one mx pattern when
/// the mode is enforce or testing.
pub fn parse_mta_sts_policy(body: &str) -> Option<MtaStsMode> {
    let mut version_ok = false;
    let mut mode = None;
    let mut max_age_ok = false;
    let mut mx_count = 0;
    for line in body.lines() {
        let Some((k, v)) = line.split_once(':') else {
            continue;
        };
        match k.trim().to_ascii_lowercase().as_str() {
            "version" => version_ok = v.trim().eq_ignore_ascii_case("STSv1"),
            "mode" => {
                mode = match v.trim().to_ascii_lowercase().as_str() {
                    "enforce" => Some(MtaStsMode::Enforce),
                    "testing" => Some(MtaStsMode::Testing),
                    "none" => Some(MtaStsMode::None),
                    _ => None,
                }
            }
            "max_age" => max_age_ok = v.trim().parse::<u64>().is_ok(),
            "mx" if !v.trim().is_empty() => mx_count += 1,
            _ => {}
        }
    }
    if !version_ok || !max_age_ok {
        return None;
    }
    match mode {
        Some(MtaStsMode::Enforce | MtaStsMode::Testing) if mx_count == 0 => None,
        m => m,
    }
}

pub fn is_tls_rpt(txt: &str) -> bool {
    let t = txt.trim().to_ascii_lowercase().replace(' ', "");
    t.starts_with("v=tlsrptv1") && t.contains("rua=")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn spf_basic() {
        let s = parse_spf("v=spf1 include:_spf.google.com include:mailgun.org ~all");
        assert_eq!(s.all, SpfAll::SoftFail);
        assert_eq!(s.lookups, 2);
        assert!(!s.uses_ptr);
        assert_eq!(s.includes, vec!["_spf.google.com", "mailgun.org"]);
    }

    #[test]
    fn spf_qualifiers_and_ptr() {
        assert_eq!(parse_spf("v=spf1 -all").all, SpfAll::Fail);
        assert_eq!(parse_spf("v=spf1 +all").all, SpfAll::Pass);
        assert_eq!(parse_spf("v=spf1 all").all, SpfAll::Pass);
        assert_eq!(parse_spf("v=spf1 ?all").all, SpfAll::Neutral);
        assert_eq!(parse_spf("v=spf1 ip4:1.2.3.4").all, SpfAll::Missing);
        let s = parse_spf("v=spf1 ptr a mx exists:%{i}.x.example redirect=_spf.example.net");
        assert!(s.uses_ptr);
        assert_eq!(s.lookups, 5);
        assert_eq!(s.redirect.as_deref(), Some("_spf.example.net"));
    }

    #[test]
    fn spf_detection() {
        assert!(is_spf("v=spf1 -all"));
        assert!(is_spf("V=SPF1 include:x ~all"));
        assert!(!is_spf("v=spf10 -all"));
        assert!(!is_spf("google-site-verification=abc"));
    }

    #[test]
    fn dmarc_parse() {
        let d = parse_dmarc("v=DMARC1; p=reject; sp=none; pct=50; rua=mailto:d@example.com");
        assert_eq!(d.policy, Some(DmarcPolicy::Reject));
        assert_eq!(d.subdomain_policy, Some(DmarcPolicy::None));
        assert_eq!(d.pct, 50);
        assert!(d.has_rua);
        let d = parse_dmarc("v=DMARC1;p=none");
        assert_eq!(d.policy, Some(DmarcPolicy::None));
        assert_eq!(d.pct, 100);
        assert!(!d.has_rua);
        assert!(is_dmarc("v=DMARC1; p=none"));
        assert!(is_dmarc("v = DMARC1;p=none"));
    }

    #[test]
    fn mta_sts() {
        let body = "version: STSv1\nmode: enforce\nmx: mail.example.com\nmax_age: 604800\n";
        assert_eq!(parse_mta_sts_policy(body), Some(MtaStsMode::Enforce));
        assert_eq!(parse_mta_sts_policy("mode: enforce"), None);
        // Missing max_age or mx makes an enforce policy invalid.
        assert_eq!(
            parse_mta_sts_policy("version: STSv1\nmode: enforce\n"),
            None
        );
        assert_eq!(
            parse_mta_sts_policy("version: STSv1\nmode: enforce\nmax_age: 86400\n"),
            None
        );
        assert_eq!(
            parse_mta_sts_policy("version: STSv1\nmode: none\nmax_age: 86400\n"),
            Some(MtaStsMode::None)
        );
        assert!(is_mta_sts_txt("v=STSv1; id=20260101"));
        assert!(is_tls_rpt("v=TLSRPTv1; rua=mailto:tls@example.com"));
        assert!(!is_tls_rpt("v=TLSRPTv1;"));
    }
}

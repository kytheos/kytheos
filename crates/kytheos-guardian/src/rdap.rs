//! Domain registration dates from RDAP, the registries' official successor to WHOIS.
//!
//! The IANA bootstrap file (RFC 9224, <https://data.iana.org/rdap/dns.json>) says
//! which registry answers for each ending. The host loads it (the API caches it
//! for a day) and passes it in; this module only parses.

use serde::Deserialize;
use std::collections::HashMap;

pub const BOOTSTRAP_URL: &str = "https://data.iana.org/rdap/dns.json";

/// Which RDAP service answers for which ending.
#[derive(Debug, Clone, Default)]
pub struct Bootstrap {
    /// Ending (`com`, `in`, `xn--...`) to HTTPS base URL ending in `/`.
    bases: HashMap<String, String>,
    pub publication: String,
}

#[derive(Deserialize)]
struct RawBootstrap {
    #[serde(default)]
    publication: String,
    services: Vec<(Vec<String>, Vec<String>)>,
}

impl Bootstrap {
    /// Parse the IANA file. Only HTTPS services are kept.
    pub fn parse(json: &str) -> Result<Self, String> {
        let raw: RawBootstrap = serde_json::from_str(json).map_err(|e| e.to_string())?;
        let mut bases = HashMap::new();
        for (tlds, urls) in raw.services {
            let Some(base) = urls.iter().find(|u| u.starts_with("https://")) else {
                continue;
            };
            let base = if base.ends_with('/') {
                base.clone()
            } else {
                format!("{base}/")
            };
            for tld in tlds {
                bases.insert(tld.to_ascii_lowercase(), base.clone());
            }
        }
        if bases.is_empty() {
            return Err("no services".into());
        }
        Ok(Self {
            bases,
            publication: raw.publication,
        })
    }

    /// A compact text form (`publication` on the first line, then `base tld tld ...`
    /// per service) that is much cheaper to load than the IANA JSON. Hosts cache this.
    pub fn to_compact(&self) -> String {
        let mut by_base: std::collections::BTreeMap<&str, Vec<&str>> = Default::default();
        for (tld, base) in &self.bases {
            by_base.entry(base.as_str()).or_default().push(tld.as_str());
        }
        let mut out = String::with_capacity(self.bases.len() * 12);
        out.push_str(&self.publication);
        for (base, mut tlds) in by_base {
            tlds.sort_unstable();
            out.push('\n');
            out.push_str(base);
            for t in tlds {
                out.push(' ');
                out.push_str(t);
            }
        }
        out
    }

    /// Load the form written by [`Bootstrap::to_compact`].
    pub fn from_compact(text: &str) -> Result<Self, String> {
        let mut lines = text.lines();
        let publication = lines.next().unwrap_or_default().to_string();
        let mut bases = HashMap::new();
        for line in lines {
            let mut it = line.split(' ');
            let Some(base) = it
                .next()
                .filter(|b| b.starts_with("https://") && b.ends_with('/'))
            else {
                return Err("bad line".into());
            };
            for tld in it {
                bases.insert(tld.to_string(), base.to_string());
            }
        }
        if bases.is_empty() {
            return Err("no services".into());
        }
        Ok(Self { bases, publication })
    }

    pub fn len(&self) -> usize {
        self.bases.len()
    }

    pub fn is_empty(&self) -> bool {
        self.bases.is_empty()
    }

    /// The RDAP query URL for a registrable domain, or `None` when its ending has no RDAP service.
    pub fn domain_url(&self, registrable: &str) -> Option<String> {
        let tld = registrable.rsplit('.').next()?;
        let base = self.bases.get(tld)?;
        Some(format!("{base}domain/{registrable}"))
    }

    /// Is this ending known to have an RDAP service?
    pub fn has_tld(&self, tld: &str) -> bool {
        self.bases.contains_key(tld)
    }
}

#[derive(Deserialize)]
struct Event {
    #[serde(rename = "eventAction")]
    action: String,
    #[serde(rename = "eventDate")]
    date: String,
}

#[derive(Deserialize)]
struct DomainObject {
    #[serde(default)]
    events: Vec<Event>,
}

/// The registration date in an RDAP domain answer, as days since 1970-01-01, and the date text.
pub fn registration_day(json: &str) -> Option<(i64, String)> {
    let obj: DomainObject = serde_json::from_str(json).ok()?;
    let ev = obj.events.iter().find(|e| e.action == "registration")?;
    let day = parse_day(&ev.date)?;
    Some((day, ev.date.get(..10).unwrap_or(&ev.date).to_string()))
}

/// Parse the date part of an RFC 3339 timestamp (`2024-03-05T10:00:00Z`) into days since the epoch.
pub fn parse_day(ts: &str) -> Option<i64> {
    let d = ts.get(..10)?;
    let mut it = d.split('-');
    let y: i64 = it.next()?.parse().ok()?;
    let m: u32 = it.next()?.parse().ok()?;
    let day: u32 = it.next()?.parse().ok()?;
    if !(1..=12).contains(&m) || !(1..=31).contains(&day) {
        return None;
    }
    Some(days_from_civil(y, m, day))
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's algorithm).
pub fn days_from_civil(y: i64, m: u32, d: u32) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = if y >= 0 { y } else { y - 399 } / 400;
    let yoe = y - era * 400;
    let m = i64::from(m);
    let d = i64::from(d);
    let mp = if m > 2 { m - 3 } else { m + 9 };
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146_097 + doe - 719_468
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &str = r#"{
      "publication": "2026-09-30T23:00:03Z",
      "services": [
        [["com", "net"], ["https://rdap.verisign.com/com/v1/"]],
        [["in"], ["http://old.example/", "https://rdap.nixiregistry.in/rdap/"]],
        [["kg"], ["http://rdap.cctld.kg/"]],
        [["org"], ["https://rdap.publicinterestregistry.org/rdap"]]
      ]
    }"#;

    #[test]
    fn parses_bootstrap() {
        let b = Bootstrap::parse(SAMPLE).unwrap_or_default();
        assert_eq!(b.len(), 4);
        assert_eq!(b.publication, "2026-09-30T23:00:03Z");
        assert_eq!(
            b.domain_url("example.com").as_deref(),
            Some("https://rdap.verisign.com/com/v1/domain/example.com")
        );
        assert_eq!(
            b.domain_url("example.co.in").as_deref(),
            Some("https://rdap.nixiregistry.in/rdap/domain/example.co.in")
        );
        // A base without a trailing slash gets one.
        assert_eq!(
            b.domain_url("example.org").as_deref(),
            Some("https://rdap.publicinterestregistry.org/rdap/domain/example.org")
        );
        // HTTP only services are not used.
        assert!(b.domain_url("example.kg").is_none());
        assert!(b.domain_url("example.ae").is_none());
        assert!(Bootstrap::parse("{}").is_err());
        assert!(Bootstrap::parse(r#"{"services": []}"#).is_err());
    }

    #[test]
    fn compact_round_trip() {
        let b = Bootstrap::parse(SAMPLE).unwrap_or_default();
        let text = b.to_compact();
        assert!(text.starts_with("2026-09-30T23:00:03Z\n"), "{text}");
        let c = Bootstrap::from_compact(&text).unwrap_or_default();
        assert_eq!(c.len(), b.len());
        assert_eq!(c.publication, b.publication);
        for d in ["a.com", "a.net", "a.co.in", "a.org", "a.kg"] {
            assert_eq!(c.domain_url(d), b.domain_url(d), "{d}");
        }
        assert!(Bootstrap::from_compact("").is_err());
        assert!(Bootstrap::from_compact("x\nhttp://bad/ com").is_err());
    }

    #[test]
    fn reads_registration_date() {
        let body = r#"{"objectClassName":"domain","ldhName":"EXAMPLE.COM","events":[
            {"eventAction":"registration","eventDate":"1995-08-14T04:00:00Z"},
            {"eventAction":"expiration","eventDate":"2027-08-13T04:00:00Z"}]}"#;
        let (day, text) = registration_day(body).unwrap_or((0, String::new()));
        assert_eq!(text, "1995-08-14");
        assert_eq!(day, days_from_civil(1995, 8, 14));
        assert!(registration_day(r#"{"events":[]}"#).is_none());
        assert!(registration_day("not json").is_none());
    }

    #[test]
    fn civil_days() {
        assert_eq!(days_from_civil(1970, 1, 1), 0);
        assert_eq!(days_from_civil(2000, 3, 1), 11_017);
        assert_eq!(days_from_civil(2026, 10, 7), 20_733);
        assert_eq!(parse_day("2026-10-07T10:00:00+05:30"), Some(20_733));
        assert_eq!(parse_day("2026-13-01"), None);
        assert_eq!(parse_day("bad"), None);
    }
}

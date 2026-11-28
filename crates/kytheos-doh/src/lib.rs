//! DNS over HTTPS using the JSON API of a validating public resolver
//! (Cloudflare 1.1.1.1 by default). Works anywhere an [`Http`] client exists,
//! including Cloudflare Workers, which cannot send raw DNS packets.
//!
//! The resolver validates DNSSEC; its AD flag is passed through as
//! [`DnsAnswer::authenticated`].

use kytheos_core::net::{DnsAnswer, DnsStatus, Http, NetError, RecordType, Resolver};
use serde::Deserialize;

pub const CLOUDFLARE_DOH: &str = "https://cloudflare-dns.com/dns-query";

pub struct DohResolver<H> {
    http: H,
    endpoint: String,
}

impl<H: Http> DohResolver<H> {
    pub fn new(http: H) -> Self {
        Self::with_endpoint(http, CLOUDFLARE_DOH)
    }

    pub fn with_endpoint(http: H, endpoint: impl Into<String>) -> Self {
        Self {
            http,
            endpoint: endpoint.into(),
        }
    }
}

#[derive(Deserialize)]
struct DohJson {
    #[serde(rename = "Status")]
    status: u16,
    #[serde(rename = "AD", default)]
    ad: bool,
    #[serde(rename = "Answer", default)]
    answer: Vec<DohRecord>,
}

#[derive(Deserialize)]
struct DohRecord {
    #[serde(rename = "type")]
    rtype: u16,
    data: String,
}

/// Join the quoted character strings of a TXT record: `"a" "b"` becomes `ab`.
pub fn unquote_txt(data: &str) -> String {
    let d = data.trim();
    if !d.starts_with('"') {
        return d.to_string();
    }
    let mut out = String::new();
    let mut in_str = false;
    let mut escaped = false;
    for ch in d.chars() {
        match (in_str, escaped, ch) {
            (true, true, c) => {
                out.push(c);
                escaped = false;
            }
            (true, false, '\\') => escaped = true,
            (true, false, '"') => in_str = false,
            (true, false, c) => out.push(c),
            (false, _, '"') => in_str = true,
            _ => {}
        }
    }
    out
}

/// Parse a DoH JSON body into an answer for `rtype` (CNAME steps are skipped).
pub fn parse_doh_json(body: &str, rtype: RecordType) -> Result<DnsAnswer, NetError> {
    let json: DohJson =
        serde_json::from_str(body).map_err(|e| NetError::Invalid(format!("DoH JSON: {e}")))?;
    let status = match json.status {
        0 => DnsStatus::NoError,
        2 => DnsStatus::ServFail,
        3 => DnsStatus::NxDomain,
        other => DnsStatus::Other(other),
    };
    let records = json
        .answer
        .into_iter()
        .filter(|r| r.rtype == rtype.code())
        .map(|r| {
            if rtype == RecordType::Txt {
                unquote_txt(&r.data)
            } else {
                r.data
            }
        })
        .collect();
    Ok(DnsAnswer {
        status,
        records,
        authenticated: json.ad,
    })
}

impl<H: Http> Resolver for DohResolver<H> {
    async fn query(&self, name: &str, rtype: RecordType) -> Result<DnsAnswer, NetError> {
        let mut url = url::Url::parse(&self.endpoint)
            .map_err(|e| NetError::Invalid(format!("endpoint: {e}")))?;
        url.query_pairs_mut()
            .append_pair("name", name)
            .append_pair("type", rtype.as_str());
        let resp = self
            .http
            .get(url.as_str(), &[("accept", "application/dns-json")])
            .await?;
        if resp.status != 200 {
            return Err(NetError::Invalid(format!("DoH HTTP {}", resp.status)));
        }
        let answer = parse_doh_json(&resp.body, rtype)?;
        if answer.status == DnsStatus::ServFail {
            return Err(NetError::Invalid("SERVFAIL".into()));
        }
        Ok(answer)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::executor::block_on;
    use kytheos_core::net::HttpResponse;
    use std::cell::RefCell;

    #[test]
    fn unquotes_txt_strings() {
        assert_eq!(unquote_txt("\"v=spf1 -all\""), "v=spf1 -all");
        assert_eq!(
            unquote_txt("\"v=DKIM1; k=rsa; p=AB\" \"CD\""),
            "v=DKIM1; k=rsa; p=ABCD"
        );
        assert_eq!(unquote_txt("\"say \\\"hi\\\"\""), "say \"hi\"");
        assert_eq!(unquote_txt("plain"), "plain");
    }

    #[test]
    fn parses_answers_and_ad_flag() {
        let body = r#"{"Status":0,"TC":false,"RD":true,"RA":true,"AD":true,"CD":false,
            "Question":[{"name":"example.com","type":16}],
            "Answer":[{"name":"example.com","type":5,"TTL":60,"data":"alias.example.net."},
                      {"name":"example.com","type":16,"TTL":300,"data":"\"v=spf1 -all\""}]}"#;
        let a = parse_doh_json(body, RecordType::Txt).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(a.status, DnsStatus::NoError);
        assert!(a.authenticated);
        assert_eq!(a.records, vec!["v=spf1 -all".to_string()]);
    }

    #[test]
    fn nxdomain_has_no_records() {
        let a = parse_doh_json(r#"{"Status":3,"AD":false}"#, RecordType::A)
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(a.status, DnsStatus::NxDomain);
        assert!(a.records.is_empty());
    }

    struct Recorder(RefCell<Vec<String>>);
    impl Http for Recorder {
        async fn get(&self, url: &str, headers: &[(&str, &str)]) -> Result<HttpResponse, NetError> {
            assert!(headers.contains(&("accept", "application/dns-json")));
            self.0.borrow_mut().push(url.to_string());
            Ok(HttpResponse {
                status: 200,
                headers: vec![],
                body: r#"{"Status":0,"AD":false,"Answer":[{"type":1,"data":"203.0.113.1"}]}"#
                    .into(),
            })
        }
    }

    #[test]
    fn builds_query_url() {
        let r = DohResolver::new(Recorder(RefCell::new(vec![])));
        let a = block_on(r.query("example.com", RecordType::A)).unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(a.records, vec!["203.0.113.1".to_string()]);
        let urls = r.http.0.borrow();
        assert_eq!(
            urls[0],
            "https://cloudflare-dns.com/dns-query?name=example.com&type=A"
        );
    }
}

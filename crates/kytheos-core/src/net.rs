//! Network interfaces used by the engines.
//!
//! Engines never open sockets themselves. They call these traits, which are
//! implemented once for native programs (the CLI) and once for Cloudflare
//! Workers. That keeps every engine testable with fixtures and makes it
//! impossible for an engine to reach anything the host does not allow.

#![allow(async_fn_in_trait)] // implementations run on single threaded runtimes (Workers, CLI)

use std::fmt;

/// DNS record types the engines ask for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RecordType {
    A,
    Aaaa,
    Caa,
    Cname,
    Mx,
    Txt,
}

impl RecordType {
    pub fn as_str(self) -> &'static str {
        match self {
            RecordType::A => "A",
            RecordType::Aaaa => "AAAA",
            RecordType::Caa => "CAA",
            RecordType::Cname => "CNAME",
            RecordType::Mx => "MX",
            RecordType::Txt => "TXT",
        }
    }

    /// Numeric type code (RFC 1035 and later).
    pub fn code(self) -> u16 {
        match self {
            RecordType::A => 1,
            RecordType::Cname => 5,
            RecordType::Mx => 15,
            RecordType::Txt => 16,
            RecordType::Aaaa => 28,
            RecordType::Caa => 257,
        }
    }
}

impl fmt::Display for RecordType {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Response code of a DNS query.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsStatus {
    NoError,
    NxDomain,
    ServFail,
    Other(u16),
}

/// Answer to one DNS question.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAnswer {
    pub status: DnsStatus,
    /// Record data as presentation text. TXT strings are already joined and unquoted.
    pub records: Vec<String>,
    /// The resolver validated the answer with DNSSEC (the AD flag).
    pub authenticated: bool,
}

impl DnsAnswer {
    pub fn empty(status: DnsStatus) -> Self {
        Self {
            status,
            records: Vec::new(),
            authenticated: false,
        }
    }
}

/// An HTTP response, reduced to what the engines need.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    pub status: u16,
    /// Header names in lower case.
    pub headers: Vec<(String, String)>,
    /// Body as text, truncated by the host to a safe size.
    pub body: String,
}

impl HttpResponse {
    pub fn header(&self, name: &str) -> Option<&str> {
        let name = name.to_ascii_lowercase();
        self.headers
            .iter()
            .find(|(k, _)| *k == name)
            .map(|(_, v)| v.as_str())
    }
}

/// Why a network call failed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NetError {
    /// Could not connect, TLS failed (for example an invalid certificate) or the host refused.
    Connect(String),
    Timeout,
    /// The response could not be understood.
    Invalid(String),
    /// The host policy refused the request (for example a private address).
    Blocked(String),
}

impl fmt::Display for NetError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            NetError::Connect(m) => write!(f, "connection failed: {m}"),
            NetError::Timeout => f.write_str("timed out"),
            NetError::Invalid(m) => write!(f, "invalid response: {m}"),
            NetError::Blocked(m) => write!(f, "blocked: {m}"),
        }
    }
}

impl std::error::Error for NetError {}

/// Resolve DNS records.
pub trait Resolver {
    async fn query(&self, name: &str, rtype: RecordType) -> Result<DnsAnswer, NetError>;
}

/// Fetch a URL with GET. Redirects are NOT followed: the engines inspect them.
pub trait Http {
    async fn get(&self, url: &str, headers: &[(&str, &str)]) -> Result<HttpResponse, NetError>;
}

//! Domain and IP helpers shared by the checks.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// ASCII (punycode) form, lower case. Falls back to the lower-cased input when IDNA rejects it.
pub fn ascii(domain: &str) -> String {
    let d = domain.trim().trim_end_matches('.').to_lowercase();
    idna::domain_to_ascii(&d).unwrap_or(d)
}

/// Readable Unicode form of a domain (`xn--...` decoded).
pub fn unicode(domain: &str) -> String {
    let d = ascii(domain);
    let (u, res) = idna::domain_to_unicode(&d);
    if res.is_ok() {
        u
    } else {
        d
    }
}

/// Organisational (registrable) domain, as used by relaxed DMARC alignment (RFC 7489 section
/// 3.2). Uses the built-in short list of multi-part suffixes from the look-alike crate, not the
/// full Public Suffix List, so a few unusual suffixes may be treated as one part.
pub fn org(domain: &str) -> String {
    let d = ascii(domain);
    match kytheos_lookalike::generate::split(&d) {
        Some((label, suffix)) => format!("{label}.{suffix}"),
        None => d,
    }
}

/// The brand label of the registrable domain, in Unicode.
pub fn brand_label(domain: &str) -> String {
    let d = ascii(domain);
    match kytheos_lookalike::generate::split(&d) {
        Some((label, _)) => unicode(&label),
        None => unicode(&d),
    }
}

/// Domain part of `user@domain`, or the input when it has no `@`.
pub fn domain_of(addr: &str) -> String {
    let a = addr.trim().trim_matches(['<', '>']);
    a.rsplit_once('@').map_or(a, |(_, d)| d).to_lowercase()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpClass {
    Public,
    Private,
    Loopback,
    LinkLocal,
    SharedAddressSpace,
    Unspecified,
}

impl IpClass {
    pub fn label(self) -> &'static str {
        match self {
            IpClass::Public => "public",
            IpClass::Private => "private (RFC 1918 or unique local)",
            IpClass::Loopback => "loopback",
            IpClass::LinkLocal => "link-local",
            IpClass::SharedAddressSpace => "shared address space (RFC 6598)",
            IpClass::Unspecified => "unspecified",
        }
    }
}

fn classify_v4(ip: Ipv4Addr) -> IpClass {
    let o = ip.octets();
    if ip.is_loopback() {
        IpClass::Loopback
    } else if ip.is_private() {
        IpClass::Private
    } else if ip.is_link_local() {
        IpClass::LinkLocal
    } else if o[0] == 100 && (64..=127).contains(&o[1]) {
        IpClass::SharedAddressSpace
    } else if ip.is_unspecified() {
        IpClass::Unspecified
    } else {
        // Documentation ranges (RFC 5737) are deliberately treated as ordinary public addresses:
        // they stand in for real servers in examples and tests.
        IpClass::Public
    }
}

fn classify_v6(ip: Ipv6Addr) -> IpClass {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return classify_v4(v4);
    }
    let first = ip.segments()[0];
    if ip.is_loopback() {
        IpClass::Loopback
    } else if first & 0xfe00 == 0xfc00 {
        IpClass::Private
    } else if first & 0xffc0 == 0xfe80 {
        IpClass::LinkLocal
    } else if ip.is_unspecified() {
        IpClass::Unspecified
    } else {
        IpClass::Public
    }
}

pub fn classify(ip: IpAddr) -> IpClass {
    match ip {
        IpAddr::V4(v) => classify_v4(v),
        IpAddr::V6(v) => classify_v6(v),
    }
}

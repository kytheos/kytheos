//! Validate and normalise the domain a visitor types in.
//!
//! Only public registrable style names are accepted. IP addresses, single
//! label names, internal suffixes and anything with a scheme, path or port are
//! rejected before any lookup happens.

use thiserror::Error;

#[derive(Debug, Error, PartialEq, Eq)]
pub enum NameError {
    #[error("Enter a domain name, for example example.com.")]
    Empty,
    #[error("Enter only the domain name, without http://, paths or ports.")]
    NotBare,
    #[error("IP addresses are not supported. Enter a domain name.")]
    IpAddress,
    #[error("Enter a full domain name with a dot, for example example.com.")]
    SingleLabel,
    #[error("This looks like an internal name. Only public domains can be checked.")]
    Internal,
    #[error("That is not a valid domain name.")]
    Invalid,
    #[error("That domain name is too long.")]
    TooLong,
}

/// Suffixes that never resolve on the public internet (RFC 6761, RFC 6762, RFC 8375 and common private use).
const INTERNAL_SUFFIXES: &[&str] = &[
    "localhost",
    "local",
    "internal",
    "intranet",
    "lan",
    "home",
    "home.arpa",
    "corp",
    "private",
    "test",
    "invalid",
    "example",
    "arpa",
    "onion",
];

/// Normalise user input into an ASCII (punycode) lower case domain.
pub fn normalise(input: &str) -> Result<String, NameError> {
    let s = input.trim().trim_end_matches('.');
    if s.is_empty() {
        return Err(NameError::Empty);
    }
    if s.contains("://") || s.contains('/') || s.contains(':') || s.contains('@') || s.contains(' ')
    {
        return Err(NameError::NotBare);
    }
    if s.parse::<std::net::IpAddr>().is_ok() || s.chars().all(|c| c.is_ascii_digit() || c == '.') {
        return Err(NameError::IpAddress);
    }
    let ascii = idna::domain_to_ascii(s).map_err(|_| NameError::Invalid)?;
    let ascii = ascii.to_ascii_lowercase();
    if ascii.len() > 253 {
        return Err(NameError::TooLong);
    }
    let labels: Vec<&str> = ascii.split('.').collect();
    if labels.len() < 2 {
        return Err(NameError::SingleLabel);
    }
    for l in &labels {
        let ok = !l.is_empty()
            && l.len() <= 63
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.chars().all(|c| c.is_ascii_alphanumeric() || c == '-');
        if !ok {
            return Err(NameError::Invalid);
        }
    }
    let tld = labels.last().copied().unwrap_or_default();
    if tld.chars().all(|c| c.is_ascii_digit()) {
        return Err(NameError::Invalid);
    }
    for suffix in INTERNAL_SUFFIXES {
        if ascii == *suffix || ascii.ends_with(&format!(".{suffix}")) {
            return Err(NameError::Internal);
        }
    }
    Ok(ascii)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn accepts_and_normalises() {
        assert_eq!(normalise(" Example.COM. "), Ok("example.com".into()));
        assert_eq!(normalise("mail.kytheos.com"), Ok("mail.kytheos.com".into()));
        assert_eq!(normalise("bücher.de"), Ok("xn--bcher-kva.de".into()));
    }

    #[test]
    fn rejects_urls_and_addresses() {
        assert_eq!(normalise("https://example.com"), Err(NameError::NotBare));
        assert_eq!(normalise("example.com/path"), Err(NameError::NotBare));
        assert_eq!(normalise("example.com:443"), Err(NameError::NotBare));
        assert_eq!(normalise("10.0.0.1"), Err(NameError::IpAddress));
        assert_eq!(normalise("::1"), Err(NameError::NotBare));
    }

    #[test]
    fn rejects_internal_and_malformed() {
        assert_eq!(normalise("localhost"), Err(NameError::SingleLabel));
        assert_eq!(normalise("printer.local"), Err(NameError::Internal));
        assert_eq!(normalise("router.home.arpa"), Err(NameError::Internal));
        assert_eq!(normalise("-bad.com"), Err(NameError::Invalid));
        assert_eq!(normalise(""), Err(NameError::Empty));
        assert_eq!(normalise("a..com"), Err(NameError::Invalid));
    }
}

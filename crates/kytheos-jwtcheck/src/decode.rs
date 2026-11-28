//! Splitting and decoding a compact JWS (RFC 7515 section 7.1) or JWE (RFC 7516 section 3.1).
//! Nothing here verifies anything: it only reads what the token says about itself.

use serde::de::{Deserialize, Deserializer, MapAccess, Visitor};
use serde_json::{Map, Value};
use std::fmt;

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    /// Three parts: signed (or unsecured) token.
    Jws,
    /// Five parts: encrypted token.
    Jwe,
}

/// A JSON object read with duplicate member names detected (RFC 7515 section 4, RFC 7519 section 4).
#[derive(Debug, Default)]
pub struct Object {
    pub map: Map<String, Value>,
    pub duplicates: Vec<String>,
}

impl<'de> Deserialize<'de> for Object {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Object;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a JSON object")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut m: A) -> Result<Object, A::Error> {
                let mut o = Object::default();
                while let Some(k) = m.next_key::<String>()? {
                    let v: Value = m.next_value()?;
                    if o.map.insert(k.clone(), v).is_some() && !o.duplicates.contains(&k) {
                        o.duplicates.push(k);
                    }
                }
                Ok(o)
            }
        }
        d.deserialize_map(V)
    }
}

#[derive(Debug)]
pub struct Parsed {
    pub kind: Kind,
    pub header: Object,
    /// The claims set, for a JWS whose payload is a JSON object.
    pub payload: Option<Object>,
    /// Why the payload could not be read as claims (JWE, or a JWS payload that is not a JSON object).
    pub payload_note: Option<&'static str>,
    /// Length in bytes of the decoded signature (JWS) or authentication tag (JWE).
    pub signature_len: usize,
    /// Segments that are not strict base64url (padding or the standard alphabet).
    pub nonconformant: Vec<&'static str>,
    pub segments: usize,
    /// Token length in characters.
    pub length: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    Empty,
    TooLarge,
    NotJwt(String),
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::Empty => f.write_str("Paste the token you want to check."),
            ParseError::TooLarge => write!(
                f,
                "That token is longer than {} KB, which no real token is. Check a shorter one.",
                crate::MAX_TOKEN_BYTES / 1024
            ),
            ParseError::NotJwt(why) => write!(f, "That does not look like a JWT: {why}"),
        }
    }
}

impl std::error::Error for ParseError {}

fn val(c: u8) -> Option<u8> {
    match c {
        b'A'..=b'Z' => Some(c - b'A'),
        b'a'..=b'z' => Some(c - b'a' + 26),
        b'0'..=b'9' => Some(c - b'0' + 52),
        b'-' | b'+' => Some(62),
        b'_' | b'/' => Some(63),
        _ => None,
    }
}

/// Decode base64url, leniently: accepts padding and the standard alphabet too. The second value
/// says whether the input was strictly conformant (RFC 7515 section 2: no padding, URL alphabet).
pub fn b64url_decode(s: &str) -> Option<(Vec<u8>, bool)> {
    let mut strict = true;
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    let mut acc: u32 = 0;
    let mut bits = 0;
    let mut seen_pad = false;
    for c in s.bytes() {
        if c == b'=' {
            strict = false;
            seen_pad = true;
            continue;
        }
        if seen_pad {
            return None;
        }
        if c == b'+' || c == b'/' {
            strict = false;
        }
        let v = val(c)?;
        acc = (acc << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((acc >> bits) & 0xFF) as u8);
        }
    }
    // A single leftover character cannot encode a byte.
    if s.trim_end_matches('=').len() % 4 == 1 {
        return None;
    }
    Some((out, strict))
}

/// Pull the token out of what people paste: `Bearer ...`, an `Authorization:` line, quotes,
/// angle brackets, and line breaks inside the token.
pub fn clean(input: &str) -> String {
    let mut t = input.trim();
    if t.eq_ignore_ascii_case("bearer") || t.eq_ignore_ascii_case("jwt") {
        return String::new();
    }
    if let Some((name, rest)) = t.split_once(':') {
        if name.trim().eq_ignore_ascii_case("authorization") {
            t = rest.trim();
        }
    }
    for scheme in ["bearer ", "jwt "] {
        if t.get(..scheme.len())
            .is_some_and(|p| p.eq_ignore_ascii_case(scheme))
        {
            t = t[scheme.len()..].trim();
        }
    }
    t = t.trim_matches(|c| matches!(c, '"' | '\'' | '`' | '<' | '>' | ','));
    t.chars().filter(|c| !c.is_whitespace()).collect()
}

pub fn parse(input: &str) -> Result<Parsed, ParseError> {
    if input.trim().is_empty() {
        return Err(ParseError::Empty);
    }
    if input.len() > crate::MAX_TOKEN_BYTES {
        return Err(ParseError::TooLarge);
    }
    let token = clean(input);
    if token.is_empty() {
        return Err(ParseError::Empty);
    }
    let parts: Vec<&str> = token.split('.').collect();
    let kind = match parts.len() {
        3 => Kind::Jws,
        5 => Kind::Jwe,
        n => {
            return Err(ParseError::NotJwt(format!(
                "a JWT has 3 parts (signed) or 5 parts (encrypted) separated by dots, and this has {n}."
            )))
        }
    };
    let mut nonconformant = Vec::new();
    let names: &[&str] = match kind {
        Kind::Jws => &["header", "payload", "signature"],
        Kind::Jwe => &[
            "header",
            "encrypted key",
            "initialization vector",
            "ciphertext",
            "tag",
        ],
    };
    let mut decoded: Vec<Vec<u8>> = Vec::new();
    for (i, p) in parts.iter().enumerate() {
        let Some((bytes, strict)) = b64url_decode(p) else {
            return Err(ParseError::NotJwt(format!(
                "the {} part is not base64url text.",
                names[i]
            )));
        };
        if !strict {
            nonconformant.push(names[i]);
        }
        decoded.push(bytes);
    }
    let header: Object = serde_json::from_slice(&decoded[0]).map_err(|_| {
        ParseError::NotJwt(
            "the first part does not decode to a JSON object (the token header).".to_string(),
        )
    })?;
    let (payload, payload_note) = match kind {
        Kind::Jwe => (
            None,
            Some("The payload of a JWE is encrypted; it cannot be read without the key."),
        ),
        Kind::Jws => match serde_json::from_slice::<Object>(&decoded[1]) {
            Ok(o) => (Some(o), None),
            Err(_) => (
                None,
                Some("The payload is not a JSON object, so it is not a JWT claims set."),
            ),
        },
    };
    let signature_len = decoded.last().map_or(0, Vec::len);
    Ok(Parsed {
        kind,
        header,
        payload,
        payload_note,
        signature_len,
        nonconformant,
        segments: parts.len(),
        length: token.chars().count(),
    })
}

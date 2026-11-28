//! Streamable HTTP rules, kept pure so they are tested natively and the Worker stays thin.
//!
//! From the 2026-07-28 Streamable HTTP page:
//! - one MCP endpoint that accepts POST; GET and DELETE get `405` (no sessions, no
//!   standalone stream);
//! - `Origin`, when present, must be one we allow, else `403`;
//! - a notification gets `202` with no body;
//! - a modern request must carry `MCP-Protocol-Version` and `Mcp-Method` headers that
//!   match the body, and `Mcp-Name` for `tools/call`; a mismatch is `400` with
//!   `HeaderMismatch` (-32020); `Mcp-Name` may use the `=?base64?...?=` form;
//! - a legacy request may omit `MCP-Protocol-Version` (read as `2025-03-26`); a value we
//!   do not support is `400`;
//! - `Mcp-Session-Id` and `Last-Event-ID` are ignored and never minted.
//!
//! Every answer is a single `application/json` object: no tool here streams.

use serde_json::Value;

use crate::{
    code, handle, meta_version, parse, Config, Host, Message, Reply, RpcError, LEGACY_VERSIONS,
    MODERN_VERSIONS,
};

/// Headers the transport reads, already looked up by the host (names are case insensitive).
#[derive(Debug, Clone, Default)]
pub struct Headers<'a> {
    pub protocol_version: Option<&'a str>,
    pub mcp_method: Option<&'a str>,
    pub mcp_name: Option<&'a str>,
}

/// What to send back over HTTP. `body` is `None` for `202 Accepted`.
#[derive(Debug, Clone, PartialEq)]
pub struct HttpReply {
    pub status: u16,
    pub body: Option<Value>,
}

impl From<Reply> for HttpReply {
    fn from(r: Reply) -> Self {
        HttpReply {
            status: r.http_status,
            body: Some(r.body),
        }
    }
}

/// True when the request may proceed: no `Origin` (not a browser), or one on the list.
pub fn origin_allowed(origin: Option<&str>, allowed: &[&str]) -> bool {
    match origin {
        None => true,
        Some(o) => allowed.iter().any(|a| a.eq_ignore_ascii_case(o)),
    }
}

/// Decode a header value that may use the `=?base64?...?=` sentinel. `None` when the
/// value is malformed (not visible ASCII, bad Base64 or not UTF-8).
pub fn decode_header_value(v: &str) -> Option<String> {
    if !v.bytes().all(|b| b == b'\t' || (0x20..=0x7e).contains(&b)) {
        return None;
    }
    match v
        .strip_prefix("=?base64?")
        .and_then(|r| r.strip_suffix("?="))
    {
        Some(b64) => String::from_utf8(base64_decode(b64)?).ok(),
        None => Some(v.to_string()),
    }
}

/// Standard Base64 (RFC 4648 section 4) with padding; also accepts it without padding.
fn base64_decode(s: &str) -> Option<Vec<u8>> {
    fn val(c: u8) -> Option<u32> {
        match c {
            b'A'..=b'Z' => Some((c - b'A') as u32),
            b'a'..=b'z' => Some((c - b'a' + 26) as u32),
            b'0'..=b'9' => Some((c - b'0' + 52) as u32),
            b'+' => Some(62),
            b'/' => Some(63),
            _ => None,
        }
    }
    let s = s.trim_end_matches('=');
    if s.len() % 4 == 1 {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() * 3 / 4);
    for chunk in s.as_bytes().chunks(4) {
        let mut acc: u32 = 0;
        for (i, c) in chunk.iter().enumerate() {
            acc |= val(*c)? << (18 - 6 * i as u32);
        }
        let bytes = acc.to_be_bytes();
        out.extend_from_slice(&bytes[1..chunk.len()]);
    }
    Some(out)
}

fn mismatch(what: &str) -> RpcError {
    RpcError::new(
        code::HEADER_MISMATCH,
        format!("Header mismatch: {what}"),
        400,
    )
}

/// Check the mirrored headers of a modern request against its body.
fn check_modern_headers(
    method: &str,
    params: &serde_json::Map<String, Value>,
    body_version: &str,
    h: &Headers<'_>,
) -> Result<(), RpcError> {
    match h.protocol_version {
        None => return Err(mismatch("the MCP-Protocol-Version header is missing.")),
        Some(v) if v != body_version => {
            return Err(mismatch(
                "the MCP-Protocol-Version header does not match _meta in the body.",
            ))
        }
        Some(_) => {}
    }
    match h.mcp_method {
        None => return Err(mismatch("the Mcp-Method header is missing.")),
        Some(m) if m != method => {
            return Err(mismatch("the Mcp-Method header does not match the body."))
        }
        Some(_) => {}
    }
    if method == "tools/call" {
        let body_name = params.get("name").and_then(Value::as_str);
        let Some(raw) = h.mcp_name else {
            return Err(mismatch("the Mcp-Name header is missing."));
        };
        let Some(header_name) = decode_header_value(raw) else {
            return Err(mismatch("the Mcp-Name header is malformed."));
        };
        if Some(header_name.as_str()) != body_name {
            return Err(mismatch("the Mcp-Name header does not match the body."));
        }
    }
    Ok(())
}

/// Answer one POST body on the MCP endpoint.
pub async fn handle_post<H: Host>(
    config: &Config,
    host: &H,
    headers: &Headers<'_>,
    body: &[u8],
) -> HttpReply {
    let message = match parse(body) {
        Ok(m) => m,
        Err(r) => return r.reply().into(),
    };
    match &message {
        Message::Notification { .. } | Message::Response => {
            return HttpReply {
                status: 202,
                body: None,
            }
        }
        Message::Request { id, method, params } => {
            let header_version = headers.protocol_version;
            match meta_version(params) {
                // Modern: the version itself is checked by `handle` (unsupported versions
                // get -32022 with the supported list); the mirrored headers here.
                Some(v) if MODERN_VERSIONS.contains(&v) => {
                    if let Err(e) = check_modern_headers(method, params, v, headers) {
                        return Reply::err(Some(id), &e).into();
                    }
                }
                Some(_) => {}
                None => {
                    if let Some(v) = header_version {
                        if MODERN_VERSIONS.contains(&v) && method != "initialize" {
                            // A modern header without the required body metadata.
                            let e = RpcError::new(
                                code::INVALID_PARAMS,
                                "Invalid params: requests for this protocol version must carry _meta with io.modelcontextprotocol/protocolVersion and io.modelcontextprotocol/clientCapabilities.",
                                400,
                            );
                            return Reply::err(Some(id), &e).into();
                        }
                        if !MODERN_VERSIONS.contains(&v) && !LEGACY_VERSIONS.contains(&v) {
                            let e = RpcError::new(
                                code::INVALID_REQUEST,
                                "Unsupported MCP-Protocol-Version header.",
                                400,
                            );
                            return Reply::err(Some(id), &e).into();
                        }
                    }
                }
            }
        }
    }
    match handle(config, host, message).await {
        Some(r) => r.into(),
        None => HttpReply {
            status: 202,
            body: None,
        },
    }
}

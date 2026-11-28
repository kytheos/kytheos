//! Kytheos MCP server core.
//!
//! The server side of the Model Context Protocol, shared by the local server
//! (`kytheos mcp`, stdio) and the remote one (`apps/mcp`, Streamable HTTP on
//! mcp.kytheos.com). Pure logic: no sockets, no runtime, no logging. Network
//! tools reach the internet only through the `kytheos_core::net` traits the
//! host hands over in [`Host`].
//!
//! Protocol revision: `2026-07-28` (marked latest on modelcontextprotocol.io,
//! checked 28 Nov 2026), served statelessly with per-request `_meta`. The
//! server is "dual era" as that revision's versioning page allows: a client
//! that opens with the legacy `initialize` handshake (`2025-11-25`,
//! `2025-06-18`, `2025-03-26` or `2024-11-05`) is answered under legacy
//! semantics, so today's clients keep working. No state is kept between
//! messages in either era.
//!
//! Paid tools (`secrets_check`, `dependency_check`, `config_check`, `scan_result`) are listed
//! only with [`Config::with_paid`], for a host holding a Kytheos token; see [`paid`].
//!
//! Methods: `server/discover`, `initialize`, `ping` (legacy only),
//! `tools/list` and `tools/call`. Notifications are accepted and ignored.
//! Everything else is "method not found".
//!
//! Safety rules, enforced here so every host gets them:
//! - Tool names, titles, descriptions and input schemas are fixed strings in
//!   [`tools`]; nothing from a request or a result ever reaches them.
//! - Every argument is checked against a strict schema (no unknown fields,
//!   length limits) before any engine runs.
//! - Results are data: the text block is a fixed template plus JSON, strings
//!   copied from checked sources are cleaned of control and invisible
//!   characters, and the whole result is capped in size ([`output`]).

#![allow(async_fn_in_trait)] // hosts run on single threaded runtimes (Workers, the CLI)

pub mod http;
pub mod output;
pub mod paid;
pub mod tools;

use kytheos_core::net::{Http, Resolver};
use serde_json::{json, Map, Value};

pub use tools::ToolName;

/// The revision this server implements statelessly.
pub const MODERN_VERSIONS: &[&str] = &["2026-07-28"];
/// Handshake based revisions answered through `initialize`, newest first.
pub const LEGACY_VERSIONS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];

/// `_meta` keys from the 2026-07-28 base protocol.
pub const META_VERSION: &str = "io.modelcontextprotocol/protocolVersion";
pub const META_CAPABILITIES: &str = "io.modelcontextprotocol/clientCapabilities";
pub const META_SERVER_INFO: &str = "io.modelcontextprotocol/serverInfo";

/// Largest JSON-RPC message we read, in bytes. The largest argument is an MCP config of
/// 100,000 characters, which can take about 600 KB when a client escapes text as `\uXXXX`.
pub const MAX_MESSAGE_BYTES: usize = 768 * 1024;

/// How long clients may cache `tools/list` and `server/discover` (the list only changes
/// with a release).
pub const LIST_TTL_MS: u64 = 3_600_000;

/// JSON-RPC and MCP error codes used by this server.
pub mod code {
    pub const PARSE_ERROR: i64 = -32700;
    pub const INVALID_REQUEST: i64 = -32600;
    pub const METHOD_NOT_FOUND: i64 = -32601;
    pub const INVALID_PARAMS: i64 = -32602;
    pub const INTERNAL_ERROR: i64 = -32603;
    /// 2026-07-28: HTTP headers do not match the body.
    pub const HEADER_MISMATCH: i64 = -32020;
    /// 2026-07-28: the requested protocol version is not supported.
    pub const UNSUPPORTED_VERSION: i64 = -32022;
}

/// What the network tools may use. Implemented once by the CLI and once by the Worker.
pub trait Host {
    type Dns: Resolver;
    type Web: Http;
    fn dns(&self) -> &Self::Dns;
    fn web(&self) -> &Self::Web;
    /// The RDAP bootstrap for the Guardian domain age check; `None` when it cannot be
    /// loaded (Guardian then reports the age as not checked).
    async fn rdap(&self) -> Option<kytheos_guardian::Bootstrap>;
    /// Seconds since the Unix epoch.
    fn now_unix(&self) -> i64;
    /// Lookalike candidates checked per page (each costs up to three DNS lookups).
    fn lookalike_page_size(&self) -> usize;
    /// Called once per tool call, after the arguments are valid and before the engine
    /// runs. The remote server rate limits here. `false` answers "try again later".
    async fn admit(&self, _tool: ToolName) -> bool {
        true
    }
    /// Run a paid scan with the host's Kytheos token (platform plan M4). Hosts without a token
    /// never list the paid tools; this default refuses anyway.
    async fn scan(
        &self,
        _tool: paid::ScanTool,
        _input: paid::ScanInput,
    ) -> Result<paid::ScanOutcome, String> {
        Err(paid::NOT_SIGNED_IN.to_string())
    }
    /// The state of a paid scan that was still running.
    async fn scan_result(
        &self,
        _tool: paid::ScanTool,
        _id: &str,
    ) -> Result<paid::ScanOutcome, String> {
        Err(paid::NOT_SIGNED_IN.to_string())
    }
}

/// Which tools a server offers and how it names itself.
#[derive(Debug, Clone)]
pub struct Config {
    /// Offered tools, in this order (the order is part of the cacheable list).
    pub tools: Vec<ToolName>,
    /// Version reported in `serverInfo`.
    pub version: &'static str,
}

impl Config {
    /// Every tool: the local server with network access.
    pub fn all(version: &'static str) -> Self {
        Self {
            tools: ToolName::ALL.to_vec(),
            version,
        }
    }

    /// Only the tools that work without a network (`kytheos mcp --offline`).
    pub fn offline(version: &'static str) -> Self {
        Self {
            tools: ToolName::ALL
                .iter()
                .copied()
                .filter(|t| !t.uses_network())
                .collect(),
            version,
        }
    }

    /// Add the paid tools, for a host that holds a Kytheos token.
    pub fn with_paid(mut self) -> Self {
        self.tools.extend(ToolName::PAID);
        self
    }

    fn server_info(&self) -> Value {
        json!({ "name": "kytheos", "title": "Kytheos", "version": self.version })
    }
}

/// A JSON-RPC request id: a string or an integer, never null.
#[derive(Debug, Clone, PartialEq)]
pub enum Id {
    Str(String),
    Int(i64),
}

impl Id {
    fn to_value(&self) -> Value {
        match self {
            Id::Str(s) => Value::String(s.clone()),
            Id::Int(n) => Value::from(*n),
        }
    }
}

/// Which protocol era a request belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Era {
    /// Per-request `_meta` (2026-07-28).
    Modern,
    /// `initialize` handshake revisions, or a message whose era is unknown.
    Legacy,
}

/// A parsed client message.
#[derive(Debug, Clone)]
pub enum Message {
    Request {
        id: Id,
        method: String,
        params: Map<String, Value>,
    },
    Notification {
        method: String,
    },
    /// A response from the client. This server never sends requests, so it is ignored.
    Response,
}

/// An error we answer with, plus the HTTP status the Streamable HTTP transport uses.
#[derive(Debug, Clone, PartialEq)]
pub struct RpcError {
    pub code: i64,
    pub message: String,
    pub data: Option<Value>,
    pub http_status: u16,
}

impl RpcError {
    pub fn new(code: i64, message: impl Into<String>, http_status: u16) -> Self {
        Self {
            code,
            message: message.into(),
            data: None,
            http_status,
        }
    }

    fn with_data(mut self, data: Value) -> Self {
        self.data = Some(data);
        self
    }

    pub fn to_response(&self, id: Option<&Id>) -> Value {
        let mut error = json!({ "code": self.code, "message": self.message });
        if let (Some(d), Some(obj)) = (&self.data, error.as_object_mut()) {
            obj.insert("data".into(), d.clone());
        }
        let mut out = json!({ "jsonrpc": "2.0", "error": error });
        if let (Some(id), Some(obj)) = (id, out.as_object_mut()) {
            obj.insert("id".into(), id.to_value());
        }
        out
    }
}

/// The answer to one message: a JSON-RPC response, or nothing for a notification.
#[derive(Debug, Clone, PartialEq)]
pub struct Reply {
    pub body: Value,
    pub http_status: u16,
}

impl Reply {
    fn ok(id: &Id, result: Value) -> Self {
        Self {
            body: json!({ "jsonrpc": "2.0", "id": id.to_value(), "result": result }),
            http_status: 200,
        }
    }

    fn err(id: Option<&Id>, e: &RpcError) -> Self {
        Self {
            body: e.to_response(id),
            http_status: e.http_status,
        }
    }

    /// The response as one line of JSON (stdio framing: no embedded newlines).
    pub fn to_line(&self) -> String {
        serde_json::to_string(&self.body).unwrap_or_else(|_| {
            r#"{"jsonrpc":"2.0","error":{"code":-32603,"message":"Internal error"}}"#.to_string()
        })
    }
}

/// Parse one JSON-RPC message. Batches (arrays) are not part of any supported revision
/// after 2025-03-26 and are refused.
/// A message we could not accept, with its id when it could be read.
#[derive(Debug, Clone, PartialEq)]
pub struct Rejected {
    pub id: Option<Id>,
    pub error: RpcError,
}

impl Rejected {
    pub fn reply(&self) -> Reply {
        Reply::err(self.id.as_ref(), &self.error)
    }
}

pub fn parse(bytes: &[u8]) -> Result<Message, Rejected> {
    let no_id = |error: RpcError| Rejected { id: None, error };
    if bytes.len() > MAX_MESSAGE_BYTES {
        return Err(no_id(RpcError::new(
            code::INVALID_REQUEST,
            "Message too large.",
            413,
        )));
    }
    let value: Value = serde_json::from_slice(bytes).map_err(|_| {
        no_id(RpcError::new(
            code::PARSE_ERROR,
            "Parse error: not valid JSON.",
            400,
        ))
    })?;
    let Value::Object(mut obj) = value else {
        return Err(no_id(RpcError::new(
            code::INVALID_REQUEST,
            "Send one JSON-RPC message per request. Batches are not supported.",
            400,
        )));
    };
    let invalid = |m: &str| no_id(RpcError::new(code::INVALID_REQUEST, m, 400));
    if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(invalid("Invalid request: jsonrpc must be \"2.0\"."));
    }
    let method = match obj.remove("method") {
        Some(Value::String(m)) => m,
        Some(_) => return Err(invalid("Invalid request: method must be a string.")),
        None if obj.contains_key("result") || obj.contains_key("error") => {
            return Ok(Message::Response)
        }
        None => return Err(invalid("Invalid request: method is missing.")),
    };
    let id = match obj.remove("id") {
        None => return Ok(Message::Notification { method }),
        Some(Value::String(s)) if s.len() <= 256 => Id::Str(s),
        Some(Value::Number(n)) if n.is_i64() => Id::Int(n.as_i64().unwrap_or_default()),
        Some(_) => {
            return Err(invalid(
                "Invalid request: id must be a string or an integer.",
            ))
        }
    };
    let params = match obj.remove("params") {
        None | Some(Value::Null) => Map::new(),
        Some(Value::Object(p)) => p,
        Some(_) => {
            return Err(Rejected {
                id: Some(id),
                error: RpcError::new(
                    code::INVALID_PARAMS,
                    "Invalid params: params must be an object.",
                    400,
                ),
            });
        }
    };
    Ok(Message::Request { id, method, params })
}

/// The protocol version a request declares in `_meta`, if any.
pub fn meta_version(params: &Map<String, Value>) -> Option<&str> {
    params
        .get("_meta")
        .and_then(|m| m.get(META_VERSION))
        .and_then(Value::as_str)
}

fn all_versions() -> Value {
    Value::from(
        MODERN_VERSIONS
            .iter()
            .chain(LEGACY_VERSIONS)
            .map(|v| Value::from(*v))
            .collect::<Vec<_>>(),
    )
}

/// The era and version of a request, or the error that rejects it.
fn era_of(method: &str, params: &Map<String, Value>) -> Result<Era, RpcError> {
    if method == "initialize" {
        return Ok(Era::Legacy);
    }
    let Some(meta) = params.get("_meta").and_then(Value::as_object) else {
        if method == "server/discover" {
            return Err(missing_meta());
        }
        return Ok(Era::Legacy);
    };
    let Some(version) = meta.get(META_VERSION) else {
        if method == "server/discover" {
            return Err(missing_meta());
        }
        // `_meta` without a protocol version: an older client that uses `_meta` for
        // something else, such as a progress token.
        return Ok(Era::Legacy);
    };
    let Some(version) = version.as_str() else {
        return Err(missing_meta());
    };
    if !MODERN_VERSIONS.contains(&version) {
        let requested: String = version.chars().take(32).collect();
        return Err(RpcError::new(
            code::UNSUPPORTED_VERSION,
            "Unsupported protocol version",
            400,
        )
        .with_data(json!({ "supported": all_versions(), "requested": requested })));
    }
    if !meta.get(META_CAPABILITIES).is_some_and(Value::is_object) {
        return Err(missing_meta());
    }
    Ok(Era::Modern)
}

fn missing_meta() -> RpcError {
    RpcError::new(
        code::INVALID_PARAMS,
        format!(
            "Invalid params: _meta must carry {META_VERSION} (one of {}) and {META_CAPABILITIES}.",
            MODERN_VERSIONS.join(", ")
        ),
        400,
    )
}

/// Add the fields every 2026-07-28 result carries.
fn modern(config: &Config, mut result: Value) -> Value {
    if let Some(obj) = result.as_object_mut() {
        obj.insert("resultType".into(), Value::from("complete"));
        obj.insert(
            "_meta".into(),
            json!({ META_SERVER_INFO: config.server_info() }),
        );
    }
    result
}

fn capabilities() -> Value {
    json!({ "tools": { "listChanged": false } })
}

/// Answer one message. `None` for notifications and client responses.
pub async fn handle<H: Host>(config: &Config, host: &H, message: Message) -> Option<Reply> {
    let (id, method, params) = match message {
        Message::Request { id, method, params } => (id, method, params),
        Message::Notification { .. } | Message::Response => return None,
    };
    let era = match era_of(&method, &params) {
        Ok(e) => e,
        Err(e) => return Some(Reply::err(Some(&id), &e)),
    };
    let result = match (method.as_str(), era) {
        ("server/discover", _) => Ok(modern(
            config,
            json!({
                "supportedVersions": all_versions(),
                "capabilities": capabilities(),
                "ttlMs": LIST_TTL_MS,
                "cacheScope": "public",
            }),
        )),
        ("initialize", _) => Ok(initialize(config, &params)),
        ("ping", Era::Legacy) => Ok(json!({})),
        ("tools/list", _) => list_tools(config, &params, era),
        ("tools/call", _) => call_tool(config, host, &params, era).await,
        _ => Err(RpcError::new(
            code::METHOD_NOT_FOUND,
            "Method not found",
            if era == Era::Modern { 404 } else { 200 },
        )),
    };
    Some(match result {
        Ok(r) => Reply::ok(&id, r),
        Err(e) => Reply::err(Some(&id), &e),
    })
}

/// Parse and answer one raw message (the stdio transport). `None` when nothing is sent back.
pub async fn handle_bytes<H: Host>(config: &Config, host: &H, bytes: &[u8]) -> Option<Reply> {
    match parse(bytes) {
        Ok(m) => handle(config, host, m).await,
        Err(r) => Some(r.reply()),
    }
}

fn initialize(config: &Config, params: &Map<String, Value>) -> Value {
    let asked = params
        .get("protocolVersion")
        .and_then(Value::as_str)
        .unwrap_or_default();
    // Same version when we support it, else our latest handshake version (2025-11-25
    // lifecycle, "Version Negotiation").
    let version = LEGACY_VERSIONS
        .iter()
        .find(|v| **v == asked)
        .copied()
        .unwrap_or(LEGACY_VERSIONS[0]);
    json!({
        "protocolVersion": version,
        "capabilities": capabilities(),
        "serverInfo": config.server_info(),
    })
}

fn list_tools(config: &Config, params: &Map<String, Value>, era: Era) -> Result<Value, RpcError> {
    if params.get("cursor").is_some_and(|c| !c.is_null()) {
        return Err(RpcError::new(
            code::INVALID_PARAMS,
            "Invalid params: unknown cursor.",
            200,
        ));
    }
    let list: Vec<Value> = config.tools.iter().map(|t| t.definition()).collect();
    let result = json!({ "tools": list });
    Ok(match era {
        Era::Modern => {
            let mut r = modern(config, result);
            if let Some(obj) = r.as_object_mut() {
                obj.insert("ttlMs".into(), Value::from(LIST_TTL_MS));
                obj.insert("cacheScope".into(), Value::from("public"));
            }
            r
        }
        Era::Legacy => result,
    })
}

async fn call_tool<H: Host>(
    config: &Config,
    host: &H,
    params: &Map<String, Value>,
    era: Era,
) -> Result<Value, RpcError> {
    let Some(name) = params.get("name").and_then(Value::as_str) else {
        return Err(RpcError::new(
            code::INVALID_PARAMS,
            "Invalid params: name must be a string.",
            400,
        ));
    };
    let Some(tool) = ToolName::from_name(name).filter(|t| config.tools.contains(t)) else {
        // Never echo an arbitrary name back: it is client controlled text.
        return Err(RpcError::new(
            code::INVALID_PARAMS,
            "Unknown tool. Call tools/list for the tools this server offers.",
            200,
        ));
    };
    let empty = Map::new();
    let args = match params.get("arguments") {
        None | Some(Value::Null) => &empty,
        Some(Value::Object(a)) => a,
        Some(_) => {
            return Err(RpcError::new(
                code::INVALID_PARAMS,
                "Invalid params: arguments must be an object.",
                400,
            ))
        }
    };
    let result = tools::call(tool, args, host).await;
    Ok(match era {
        Era::Modern => modern(config, result),
        Era::Legacy => result,
    })
}

#[cfg(test)]
mod tests;

//! Reading what people paste: MCP client configs (Claude Desktop, Cursor, VS Code, Windsurf,
//! Cline and similar) and tool manifests (a `tools/list` result or a bare list of tools).
//! JSON with comments (VS Code style) is accepted.

use serde_json::{Map, Value};
use std::fmt;

/// One configured server, normalised across clients.
#[derive(Debug, Clone, Default)]
pub struct Server {
    pub name: String,
    pub command: Option<String>,
    pub args: Vec<String>,
    pub env: Vec<(String, String)>,
    pub url: Option<String>,
    pub headers: Vec<(String, String)>,
    /// Tools the client runs without asking (Cline `alwaysAllow`, others `autoApprove`).
    pub auto_approve: Vec<String>,
}

/// One tool from a manifest.
#[derive(Debug, Clone, Default)]
pub struct Tool {
    pub name: String,
    pub description: String,
    /// Descriptions of parameters, which are read by the model too.
    pub param_text: Vec<(String, String)>,
}

#[derive(Debug, Clone, Default)]
pub struct Parsed {
    pub servers: Vec<Server>,
    pub tools: Vec<Tool>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    Empty,
    TooLong,
    NotJson(String),
    NothingFound,
}

impl fmt::Display for ParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            ParseError::Empty => f.write_str("Paste an MCP config or a tool list."),
            ParseError::TooLong => write!(
                f,
                "That is longer than {} characters. Paste one config file at a time.",
                crate::MAX_INPUT_CHARS
            ),
            ParseError::NotJson(e) => write!(f, "That is not valid JSON: {e}."),
            ParseError::NothingFound => f.write_str(
                "No MCP servers or tools found. Paste a config with \"mcpServers\" or \"servers\", or a list of tools.",
            ),
        }
    }
}

impl std::error::Error for ParseError {}

/// Remove // and /* */ comments outside strings, and trailing commas, so VS Code style
/// JSON with comments parses.
pub fn strip_jsonc(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    let mut in_str = false;
    while let Some(c) = chars.next() {
        if in_str {
            out.push(c);
            if c == '\\' {
                if let Some(n) = chars.next() {
                    out.push(n);
                }
            } else if c == '"' {
                in_str = false;
            }
            continue;
        }
        match (c, chars.peek()) {
            ('"', _) => {
                in_str = true;
                out.push(c);
            }
            ('/', Some('/')) => {
                for n in chars.by_ref() {
                    if n == '\n' {
                        out.push('\n');
                        break;
                    }
                }
            }
            ('/', Some('*')) => {
                chars.next();
                let mut prev = ' ';
                for n in chars.by_ref() {
                    if prev == '*' && n == '/' {
                        break;
                    }
                    prev = n;
                }
            }
            _ => out.push(c),
        }
    }
    // Trailing commas before } or ].
    let mut cleaned = String::with_capacity(out.len());
    let bytes: Vec<char> = out.chars().collect();
    let mut in_str = false;
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        if in_str {
            cleaned.push(c);
            if c == '\\' && i + 1 < bytes.len() {
                cleaned.push(bytes[i + 1]);
                i += 2;
                continue;
            }
            if c == '"' {
                in_str = false;
            }
        } else if c == '"' {
            in_str = true;
            cleaned.push(c);
        } else if c == ',' {
            let next = bytes[i + 1..].iter().find(|ch| !ch.is_whitespace());
            if !matches!(next, Some('}') | Some(']')) {
                cleaned.push(c);
            }
        } else {
            cleaned.push(c);
        }
        i += 1;
    }
    cleaned
}

pub fn parse(input: &str) -> Result<Parsed, ParseError> {
    let value: Value = serde_json::from_str(&strip_jsonc(input))
        .map_err(|e| ParseError::NotJson(e.to_string()))?;
    let mut parsed = Parsed::default();
    collect(&value, &mut parsed, 0);
    if parsed.servers.is_empty() && parsed.tools.is_empty() {
        return Err(ParseError::NothingFound);
    }
    Ok(parsed)
}

fn collect(v: &Value, out: &mut Parsed, depth: usize) {
    if depth > 4 {
        return;
    }
    match v {
        Value::Object(map) => {
            for key in ["mcpServers", "servers", "mcp_servers", "context_servers"] {
                if let Some(Value::Object(servers)) = map.get(key) {
                    for (name, s) in servers {
                        if let Value::Object(obj) = s {
                            out.servers.push(server(name, obj));
                        }
                    }
                }
            }
            if let Some(Value::Array(tools)) = map.get("tools") {
                out.tools.extend(tools.iter().filter_map(tool));
            }
            // A single server object, or wrappers such as {"mcp": {...}} and {"result": {...}}.
            if out.servers.is_empty()
                && out.tools.is_empty()
                && (map.contains_key("command") || map.contains_key("url"))
            {
                out.servers.push(server("server", map));
            }
            for key in ["mcp", "result"] {
                if let Some(inner) = map.get(key) {
                    collect(inner, out, depth + 1);
                }
            }
        }
        Value::Array(items) => {
            out.tools.extend(items.iter().filter_map(tool));
        }
        _ => {}
    }
}

fn strings(v: Option<&Value>) -> Vec<String> {
    match v {
        Some(Value::Array(a)) => a
            .iter()
            .filter_map(|x| x.as_str().map(str::to_string))
            .collect(),
        Some(Value::String(s)) => vec![s.clone()],
        _ => Vec::new(),
    }
}

fn pairs(v: Option<&Value>) -> Vec<(String, String)> {
    match v {
        Some(Value::Object(m)) => m
            .iter()
            .map(|(k, v)| {
                let value = match v {
                    Value::String(s) => s.clone(),
                    other => other.to_string(),
                };
                (k.clone(), value)
            })
            .collect(),
        _ => Vec::new(),
    }
}

fn server(name: &str, obj: &Map<String, Value>) -> Server {
    let mut auto = strings(obj.get("alwaysAllow"));
    auto.extend(strings(obj.get("autoApprove")));
    auto.extend(strings(obj.get("autoApproveTools")));
    Server {
        name: name.to_string(),
        command: obj
            .get("command")
            .and_then(Value::as_str)
            .map(str::to_string),
        args: strings(obj.get("args")),
        env: pairs(obj.get("env")),
        url: obj
            .get("url")
            .or_else(|| obj.get("serverUrl"))
            .and_then(Value::as_str)
            .map(str::to_string),
        headers: pairs(obj.get("headers")),
        auto_approve: auto,
    }
}

fn tool(v: &Value) -> Option<Tool> {
    let obj = v.as_object()?;
    let name = obj.get("name")?.as_str()?.to_string();
    let description = obj
        .get("description")
        .and_then(Value::as_str)
        .unwrap_or_default()
        .to_string();
    let mut param_text = Vec::new();
    let schema = obj.get("inputSchema").or_else(|| obj.get("input_schema"));
    if let Some(Value::Object(props)) = schema.and_then(|s| s.get("properties")) {
        for (p, def) in props {
            if let Some(d) = def.get("description").and_then(Value::as_str) {
                param_text.push((p.clone(), d.to_string()));
            }
        }
    }
    Some(Tool {
        name,
        description,
        param_text,
    })
}

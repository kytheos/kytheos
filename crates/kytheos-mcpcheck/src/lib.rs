//! Kytheos MCP and agent config scanner.
//!
//! Paste an MCP client config (Claude Desktop, Cursor, VS Code, Windsurf, Cline and others) or
//! a server's tool list; get the risky servers, tools and settings, each as a [`Check`] with
//! evidence (the server or tool and what we saw) and a fix, graded by the shared Kytheos
//! evidence model. Offline: no package registry, server or model is contacted, nothing runs,
//! and nothing is stored. Secrets are masked in every piece of evidence.

pub mod checks;
pub mod known;
pub mod parse;

use kytheos_core::{Check, Report, Status};
use kytheos_promptcheck::text::mask;
use serde::Serialize;
use std::fmt;

pub use parse::ParseError;

pub const ENGINE_VERSION: &str = concat!("mcpcheck/", env!("CARGO_PKG_VERSION"));
/// Largest input we read, in characters.
pub const MAX_INPUT_CHARS: usize = 100_000;

#[derive(Debug, Clone, Serialize)]
pub struct ServerSummary {
    pub name: String,
    /// How it starts: runner and package, or the remote URL (without query string).
    pub launch: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct McpResult {
    pub report: Report,
    pub servers: Vec<ServerSummary>,
    pub tools: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct McpError(pub ParseError);

impl fmt::Display for McpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl std::error::Error for McpError {}

/// Scan an MCP config or tool list. Pure and offline.
pub fn check_config(input: &str) -> Result<McpResult, McpError> {
    if input.trim().is_empty() {
        return Err(McpError(ParseError::Empty));
    }
    if input.chars().count() > MAX_INPUT_CHARS {
        return Err(McpError(ParseError::TooLong));
    }
    let parsed = parse::parse(input).map_err(McpError)?;
    let (secrets_check, secrets) = checks::plain_secrets(&parsed);
    let mut list: Vec<Check> = vec![
        checks::tool_poisoning(&parsed),
        secrets_check,
        checks::remote_code(&parsed),
        checks::lookalike_packages(&parsed),
        checks::unpinned(&parsed),
        checks::host_access(&parsed),
        checks::insecure_transport(&parsed),
        checks::shell_tools(&parsed),
        checks::auto_approve(&parsed),
    ];
    // Mask every secret wherever another check quotes it.
    for c in &mut list {
        for e in &mut c.evidence {
            for s in &secrets {
                if !s.is_empty() && e.observed.contains(s.as_str()) {
                    e.observed = e.observed.replace(s.as_str(), &mask(s));
                }
            }
        }
    }
    sort_checks(&mut list);
    let servers: Vec<ServerSummary> = parsed
        .servers
        .iter()
        .map(|s| {
            let l = checks::launch(s);
            let launch = match (&s.url, &l.package) {
                (Some(u), _) => u.split_once('?').map_or(u.clone(), |(u, _)| u.to_string()),
                (None, Some(p)) => format!("{} {p}", l.runner),
                (None, None) => s.command.clone().unwrap_or_default(),
            };
            let launch = secrets
                .iter()
                .fold(launch, |acc, sec| acc.replace(sec.as_str(), &mask(sec)));
            ServerSummary {
                name: s.name.clone(),
                launch,
            }
        })
        .collect();
    let subject = match (parsed.servers.len(), parsed.tools.len()) {
        (0, t) => format!("Tool list, {t} tool{}", if t == 1 { "" } else { "s" }),
        (s, 0) => format!("MCP config, {s} server{}", if s == 1 { "" } else { "s" }),
        (s, t) => format!("MCP config, {s} servers and {t} tools"),
    };
    let report = Report::new(subject, "mcp-check", ENGINE_VERSION, list);
    Ok(McpResult {
        report,
        servers,
        tools: parsed.tools.iter().map(|t| t.name.clone()).collect(),
    })
}

fn sort_checks(checks: &mut [Check]) {
    fn rank(s: Status) -> u8 {
        match s {
            Status::Fail => 0,
            Status::Warn => 1,
            Status::Error => 2,
            Status::Info => 3,
            Status::Pass => 4,
        }
    }
    checks.sort_by(|a, b| {
        rank(a.status)
            .cmp(&rank(b.status))
            .then(b.severity.cmp(&a.severity))
    });
}

#[cfg(test)]
mod tests;

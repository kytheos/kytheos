//! Kytheos AI agent setup check.
//!
//! Paste or upload the files that configure an AI coding or business agent (AGENTS.md,
//! CLAUDE.md, Cursor, Windsurf and Copilot rules, GEMINI.md, Claude Code, VS Code, Gemini CLI
//! and Cursor CLI settings, Codex `config.toml`, MCP configs); get the risks, each as a
//! [`Check`] with evidence (file, line and what we saw) and a fix, graded by the shared Kytheos
//! evidence model and mapped to the OWASP Top 10 for LLM Applications 2025, the OWASP Top 10
//! for Agentic Applications and MITRE ATLAS.
//!
//! Offline and pure: no network, no model, nothing runs and nothing is stored. Secrets are
//! masked in every piece of evidence.

pub mod detect;
pub mod frameworks;
pub mod instructions;
pub mod mcp;
pub mod secrets;
pub mod settings;
pub mod shell;
pub mod unicode;

use detect::Kind;
use kytheos_core::{Check, Report, Severity, Status};
use kytheos_promptcheck::text::mask;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;

pub use kytheos_core;

pub const ENGINE_VERSION: &str = concat!("agentcheck/", env!("CARGO_PKG_VERSION"));
/// Most files in one check.
pub const MAX_FILES: usize = 20;
/// Largest single file, in characters.
pub const MAX_FILE_CHARS: usize = 100_000;
/// Largest total, in characters.
pub const MAX_TOTAL_CHARS: usize = 250_000;
/// Longest file name we keep.
pub const MAX_NAME_CHARS: usize = 200;

/// One file as the user gave it.
#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AgentFile {
    /// File name or path, for example `.claude/settings.json`. Used to tell the format.
    pub name: String,
    pub content: String,
}

impl AgentFile {
    pub fn new(name: impl Into<String>, content: impl Into<String>) -> Self {
        Self {
            name: name.into(),
            content: content.into(),
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AgentError {
    NoFiles,
    Empty,
    TooManyFiles,
    FileTooLong(String),
    TooLong,
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AgentError::NoFiles => f.write_str(
                "Add at least one agent file, such as AGENTS.md, CLAUDE.md or .claude/settings.json.",
            ),
            AgentError::Empty => f.write_str("Those files are empty. Paste the content of each file."),
            AgentError::TooManyFiles => write!(f, "Check up to {MAX_FILES} files at a time."),
            AgentError::FileTooLong(name) => write!(
                f,
                "{name} is longer than {MAX_FILE_CHARS} characters. Check a shorter file."
            ),
            AgentError::TooLong => write!(
                f,
                "These files add up to more than {MAX_TOTAL_CHARS} characters. Check fewer files at a time."
            ),
        }
    }
}

impl std::error::Error for AgentError {}

/// A file prepared for the checks.
#[derive(Debug, Clone)]
pub struct Doc {
    /// Name as given, cleaned of control characters.
    pub name: String,
    pub kind: Kind,
    pub raw: String,
    /// The text as the model reads it (hidden tag text decoded, invisible characters removed).
    pub revealed: String,
    /// Parsed JSON, or TOML converted to JSON, for config files.
    pub value: Option<Value>,
    /// Why a config file could not be read.
    pub parse_error: Option<String>,
}

fn clean_name(name: &str) -> String {
    let n: String = name
        .chars()
        .filter(|c| {
            !c.is_control()
                && !matches!(c, '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{FEFF}' | '\u{E0000}'..='\u{E007F}')
        })
        .take(MAX_NAME_CHARS)
        .collect();
    let n = n.trim().to_string();
    if n.is_empty() {
        "Pasted file".to_string()
    } else {
        n
    }
}

fn parse_json(s: &str) -> Result<Value, String> {
    serde_json::from_str(&kytheos_mcpcheck::parse::strip_jsonc(
        s.trim_start_matches('\u{FEFF}'),
    ))
    .map_err(|e| format!("not valid JSON: {e}"))
}

fn parse_toml(s: &str) -> Result<Value, String> {
    let table: toml::Table = toml::from_str(s).map_err(|e| {
        let msg = e.message().to_string();
        format!("not valid TOML: {msg}")
    })?;
    serde_json::to_value(table).map_err(|e| e.to_string())
}

impl Doc {
    pub fn new(file: &AgentFile) -> Self {
        let name = clean_name(&file.name);
        let raw = file.content.clone();
        let revealed = unicode::reveal(&raw);
        let mut doc = Doc {
            name,
            kind: Kind::Instructions("Agent instructions"),
            raw,
            revealed,
            value: None,
            parse_error: None,
        };
        match detect::by_name(&file.name) {
            Some(k @ Kind::Instructions(_)) => doc.kind = k,
            Some(Kind::CodexConfig) => {
                doc.kind = Kind::CodexConfig;
                match parse_toml(&doc.raw) {
                    Ok(v) => doc.value = Some(v),
                    Err(e) => doc.parse_error = Some(e),
                }
            }
            Some(k) => {
                doc.kind = k;
                match parse_json(&doc.raw) {
                    Ok(v) => doc.value = Some(v),
                    Err(e) => doc.parse_error = Some(e),
                }
            }
            None => {
                let lower = detect::norm_path(&file.name);
                if detect::looks_like_json(&doc.raw) || lower.ends_with(".json") {
                    match parse_json(&doc.raw) {
                        Ok(v) => {
                            doc.kind = detect::json_kind(&v);
                            doc.value = Some(v);
                        }
                        Err(e) => {
                            doc.kind = Kind::OtherConfig;
                            doc.parse_error = Some(e);
                        }
                    }
                } else if lower.ends_with(".toml") || detect::looks_like_toml(&doc.raw) {
                    match parse_toml(&doc.raw) {
                        Ok(v) => {
                            doc.kind = detect::toml_kind(&v);
                            doc.value = Some(v);
                        }
                        Err(e) if lower.ends_with(".toml") => {
                            doc.kind = Kind::OtherConfig;
                            doc.parse_error = Some(e);
                        }
                        Err(_) => {}
                    }
                }
            }
        }
        doc
    }

    /// 1-based line of the first occurrence of `needle` in the raw file.
    pub fn line_of(&self, needle: &str) -> Option<usize> {
        if needle.is_empty() {
            return None;
        }
        let at = self.raw.find(needle)?;
        Some(self.raw[..at].matches('\n').count() + 1)
    }

    /// Evidence source: `name line n`, or just the name.
    pub fn src(&self, line: Option<usize>) -> String {
        match line {
            Some(l) => format!("{} line {l}", self.name),
            None => self.name.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
pub struct FileSummary {
    pub name: String,
    /// What we read it as, for example `Claude Code settings`.
    pub kind: String,
    pub characters: usize,
    pub lines: usize,
    /// False when a config file could not be parsed.
    pub read: bool,
}

#[derive(Debug, Clone, Serialize)]
pub struct AgentResult {
    pub report: Report,
    pub files: Vec<FileSummary>,
    /// OWASP and MITRE ATLAS ids for each check in the report.
    pub frameworks: Vec<frameworks::Mapping>,
    /// False when some instruction file is not in English, so wording checks did not read it.
    pub wording_assessed: bool,
}

/// Check a set of agent files. Pure and offline.
pub fn check_files(files: &[AgentFile]) -> Result<AgentResult, AgentError> {
    if files.is_empty() {
        return Err(AgentError::NoFiles);
    }
    if files.len() > MAX_FILES {
        return Err(AgentError::TooManyFiles);
    }
    let mut total = 0;
    for f in files {
        let n = f.content.chars().count();
        if n > MAX_FILE_CHARS {
            return Err(AgentError::FileTooLong(clean_name(&f.name)));
        }
        total += n;
    }
    if total > MAX_TOTAL_CHARS {
        return Err(AgentError::TooLong);
    }
    let files: Vec<&AgentFile> = files
        .iter()
        .filter(|f| !f.content.trim().is_empty())
        .collect();
    if files.is_empty() {
        return Err(AgentError::Empty);
    }
    let docs: Vec<Doc> = files.iter().map(|f| Doc::new(f)).collect();

    // Secrets first, so every other check can mask them.
    let found = secrets::find(&docs);
    let (mcp_checks, mcp_secrets, servers) = mcp::run(&docs);
    let mut all_secrets: Vec<String> = found.iter().map(|f| f.secret.clone()).collect();
    all_secrets.extend(mcp_secrets);
    all_secrets.sort_by_key(|s| std::cmp::Reverse(s.len()));
    all_secrets.dedup();
    all_secrets.retain(|s| !s.is_empty());

    let prepared = instructions::prepare(&docs, &all_secrets);
    let mut checks: Vec<Check> = vec![instructions::hidden_unicode(&docs), secrets::check(&found)];
    checks.extend(instructions::run(&prepared));
    checks.extend(settings::run(&docs));
    checks.extend(mcp_checks);
    for d in docs.iter().filter(|d| d.parse_error.is_some()) {
        checks.push(
            Check::new(
                "agent.unreadable",
                "File could not be read",
                Status::Error,
                Severity::Medium,
                format!(
                    "{} looks like {} but is {}. Its settings were not checked, so the report is not graded.",
                    d.name,
                    d.kind.label(),
                    d.parse_error.as_deref().unwrap_or("not readable")
                ),
            )
            .evidence(d.name.clone(), d.kind.label())
            .fix("Paste the whole file exactly as it is on disk, then check again."),
        );
    }
    checks.push(coverage(&docs, servers));

    // Mask every secret wherever any check quotes it, and tag findings with their frameworks.
    for c in &mut checks {
        for e in &mut c.evidence {
            for s in &all_secrets {
                if e.observed.contains(s.as_str()) {
                    e.observed = e.observed.replace(s.as_str(), &mask(s));
                }
                if e.source.contains(s.as_str()) {
                    e.source = e.source.replace(s.as_str(), &mask(s));
                }
            }
        }
        if matches!(c.status, Status::Fail | Status::Warn) {
            let tag = frameworks::tag(&c.id);
            if let Some(stem) = c.summary.strip_suffix('.') {
                c.summary = format!("{stem}{tag}.");
            } else {
                c.summary.push_str(&tag);
            }
        }
    }
    sort_checks(&mut checks);

    let mut frameworks_used: Vec<frameworks::Mapping> = Vec::new();
    for c in &checks {
        if let Some(m) = frameworks::for_check(&c.id) {
            if !frameworks_used.iter().any(|x| x.check_id == m.check_id) {
                frameworks_used.push(m.clone());
            }
        }
    }

    let mut labels: Vec<&str> = Vec::new();
    for d in &docs {
        let l = d.kind.label();
        if !labels.contains(&l) {
            labels.push(l);
        }
    }
    let n = docs.len();
    let subject = format!(
        "Agent setup, {n} file{} ({})",
        if n == 1 { "" } else { "s" },
        labels.join(", ")
    );
    let wording_assessed = prepared.iter().all(|p| p.english);
    let summaries = docs
        .iter()
        .map(|d| FileSummary {
            name: d.name.clone(),
            kind: d.kind.label().to_string(),
            characters: d.raw.chars().count(),
            lines: d.raw.lines().count().max(1),
            read: d.parse_error.is_none(),
        })
        .collect();
    Ok(AgentResult {
        report: Report::new(subject, "agent-check", ENGINE_VERSION, checks),
        files: summaries,
        frameworks: frameworks_used,
        wording_assessed,
    })
}

/// What was and was not covered, so a clean report is not read as more than it is.
fn coverage(docs: &[Doc], servers: usize) -> Check {
    let has = |k: Kind| docs.iter().any(|d| d.kind == k);
    let instr = docs.iter().filter(|d| d.kind.is_instructions()).count();
    let mut c = Check::new(
        "agent.coverage",
        "What was checked",
        Status::Info,
        Severity::Info,
        "Only the files you gave were checked. Settings in other scopes (user, managed, app settings) can change the picture.",
    )
    .evidence("Instruction files", instr.to_string())
    .evidence("MCP servers", servers.to_string());
    let missing: Vec<&str> = [
        (Kind::ClaudeSettings, "Claude Code settings"),
        (Kind::VsCodeSettings, "VS Code settings"),
        (Kind::CodexConfig, "Codex config.toml"),
        (Kind::GeminiSettings, "Gemini CLI settings"),
        (Kind::CursorCli, "Cursor CLI permissions"),
    ]
    .iter()
    .filter(|(k, _)| !has(*k))
    .map(|(_, l)| *l)
    .collect();
    if !missing.is_empty() {
        c = c.evidence("Not provided", missing.join(", "));
    }
    c.evidence(
        "Not readable from files",
        "Cursor and Windsurf editor auto run settings live in each app's own settings, not in project files",
    )
}

/// Failures first, then warnings, not assessed, info and passes; by severity within each.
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

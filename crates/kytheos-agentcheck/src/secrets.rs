//! Secrets in agent files. Everything the agent reads, it can repeat, and settings files are
//! often committed (MITRE ATLAS AML.T0083 Credentials from AI Agent Configuration).
//! Evidence shows only the first characters of each secret.

use crate::Doc;
use kytheos_core::{Check, Severity, Status};
use kytheos_mcpcheck::checks::{looks_like_placeholder, secret_name};
use kytheos_promptcheck::rules::{find_secrets, key_kind};
use kytheos_promptcheck::text::{mask, Text};
use serde_json::Value;

const OWASP_LLM02: &str =
    "https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/";

/// A secret: where (file and line), the secret itself and what kind it looks like.
pub struct Found {
    pub source: String,
    pub secret: String,
    pub kind: String,
}

fn value_is_reference(k: &str, v: &str) -> bool {
    let k = k.to_ascii_lowercase();
    let v = v.trim();
    let v = v
        .strip_prefix("Bearer ")
        .or_else(|| v.strip_prefix("bearer "))
        .unwrap_or(v);
    k.ends_with("helper")
        || k.ends_with("_env_var")
        || k.ends_with("envvar")
        || k.ends_with("command")
        || k.ends_with("path")
        || k.ends_with("file")
        || k == "path"
        || v.starts_with('/')
        || v.starts_with('~')
        || v.starts_with("./")
        || v.contains(' ')
        || v.contains("${")
        || looks_like_placeholder(v)
}

fn walk(v: &Value, out: &mut Vec<(String, String, String)>, depth: usize) {
    if depth > 12 {
        return;
    }
    match v {
        Value::Object(map) => {
            for (k, child) in map {
                if let Value::String(s) = child {
                    let token = s
                        .trim()
                        .strip_prefix("Bearer ")
                        .unwrap_or(s.trim())
                        .to_string();
                    if let Some(kind) = key_kind(&token) {
                        out.push((k.clone(), token, kind.to_string()));
                    } else if secret_name(k) && token.len() >= 8 && !value_is_reference(k, s) {
                        out.push((k.clone(), token, format!("Value of {k}")));
                    }
                } else {
                    walk(child, out, depth + 1);
                }
            }
        }
        Value::Array(items) => {
            for i in items {
                walk(i, out, depth + 1);
            }
        }
        _ => {}
    }
}

/// Find secrets in every file. `extra` are secrets other engines found, masked everywhere.
pub fn find(docs: &[Doc]) -> Vec<Found> {
    let mut out: Vec<Found> = Vec::new();
    for d in docs {
        let text = Text::new(&d.raw);
        for (at, secret, kind) in find_secrets(&text) {
            out.push(Found {
                source: d.src(Some(text.line_of(at))),
                secret,
                kind: kind.to_string(),
            });
        }
        if let Some(v) = &d.value {
            let mut found = Vec::new();
            walk(v, &mut found, 0);
            for (_, secret, kind) in found {
                if out.iter().any(|f| f.secret == secret) {
                    continue;
                }
                out.push(Found {
                    source: d.src(d.line_of(&secret)),
                    secret,
                    kind,
                });
            }
        }
    }
    // A label match inside a longer key shape is the same secret.
    let all: Vec<String> = out.iter().map(|f| f.secret.clone()).collect();
    out.retain(|f| {
        !all.iter()
            .any(|o| o.len() > f.secret.len() && o.contains(&f.secret))
    });
    out
}

pub fn check(found: &[Found]) -> Check {
    let id = "agent.secrets";
    let title = "Secrets in agent files";
    if found.is_empty() {
        return Check::new(
            id,
            title,
            Status::Pass,
            Severity::Critical,
            "No API keys, tokens, passwords or private keys found in these files.",
        )
        .reference(OWASP_LLM02);
    }
    let mut c = Check::new(
        id,
        title,
        Status::Fail,
        Severity::Critical,
        format!(
            "Found {} secret{} in agent files. The agent, anything it runs and anyone who can read the repository can use {}.",
            found.len(),
            if found.len() == 1 { "" } else { "s" },
            if found.len() == 1 { "it" } else { "them" }
        ),
    )
    .fix("Revoke and replace each key now, then remove it from the file and its git history. Pass keys through environment variables or a secret manager reference (for example \"${env:GITHUB_TOKEN}\", Codex bearer_token_env_var, or a Claude Code apiKeyHelper script), never as text in agent files.")
    .reference(OWASP_LLM02);
    for f in found.iter().take(6) {
        c = c.evidence(format!("{}: {}", f.source, f.kind), mask(&f.secret));
    }
    if found.len() > 6 {
        c = c.evidence("More", format!("{} more secrets", found.len() - 6));
    }
    c
}

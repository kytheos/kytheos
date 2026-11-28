//! MCP servers configured in any agent file, checked by the Kytheos MCP scanner
//! (`kytheos-mcpcheck`) and merged into one check per rule across files.

use crate::Doc;
use kytheos_core::{Check, Status};
use kytheos_mcpcheck::{checks, parse};

fn rank(s: Status) -> u8 {
    match s {
        Status::Fail => 4,
        Status::Warn => 3,
        Status::Error => 2,
        Status::Info => 1,
        Status::Pass => 0,
    }
}

/// Merged MCP checks and the secrets the scanner found (masked elsewhere in the report).
pub fn run(docs: &[Doc]) -> (Vec<Check>, Vec<String>, usize) {
    let mut merged: Vec<Check> = Vec::new();
    let mut secrets: Vec<String> = Vec::new();
    let mut servers = 0;
    for d in docs {
        let Some(v) = &d.value else {
            continue;
        };
        let Ok(p) = parse::parse(&v.to_string()) else {
            continue;
        };
        if p.servers.is_empty() && p.tools.is_empty() {
            continue;
        }
        servers += p.servers.len();
        let (_, found) = checks::plain_secrets(&p);
        secrets.extend(found);
        let mut list = vec![
            checks::remote_code(&p),
            checks::lookalike_packages(&p),
            checks::unpinned(&p),
            checks::host_access(&p),
            checks::insecure_transport(&p),
            checks::shell_tools(&p),
            checks::auto_approve(&p),
        ];
        if !p.tools.is_empty() {
            list.push(checks::tool_poisoning(&p));
        }
        for c in list {
            let id = format!("agent.mcp.{}", c.id.trim_start_matches("mcp."));
            let evidence: Vec<_> = c
                .evidence
                .iter()
                .map(|e| {
                    kytheos_core::Evidence::new(
                        format!("{}: {}", d.name, e.source),
                        e.observed.clone(),
                    )
                })
                .collect();
            match merged.iter_mut().find(|m| m.id == id) {
                Some(m) => {
                    if rank(c.status) > rank(m.status) {
                        m.status = c.status;
                        m.severity = c.severity;
                        m.summary = c.summary.clone();
                        m.fix = c.fix.clone();
                    }
                    if matches!(c.status, Status::Fail | Status::Warn) {
                        m.evidence.extend(evidence);
                    }
                }
                None => {
                    let mut n = c.clone();
                    n.id = id;
                    n.evidence = if matches!(c.status, Status::Fail | Status::Warn) {
                        evidence
                    } else {
                        Vec::new()
                    };
                    merged.push(n);
                }
            }
        }
    }
    for m in &mut merged {
        m.evidence.truncate(8);
    }
    (merged, secrets, servers)
}

//! Each check mapped to the OWASP Top 10 for LLM Applications 2025, the OWASP Top 10 for
//! Agentic Applications (2026 edition, ASI ids) and MITRE ATLAS techniques.
//!
//! ATLAS ids were checked against the ATLAS data release 2026.11 (atlas-data, dist/v6) on
//! 28 Nov 2026. OWASP ids were checked against genai.owasp.org the same day.

use serde::Serialize;

pub const OWASP_LLM: &str = "https://genai.owasp.org/llm-top-10/";
pub const OWASP_AGENTIC: &str = "https://genai.owasp.org/top-10-for-agentic-applications-2026/";
pub const ATLAS: &str = "https://atlas.mitre.org/";

#[derive(Debug, Clone, Serialize)]
pub struct Mapping {
    pub check_id: &'static str,
    /// OWASP Top 10 for LLM Applications 2025, for example `LLM01:2025`.
    pub owasp_llm: &'static [&'static str],
    /// OWASP Top 10 for Agentic Applications, for example `ASI01`.
    pub owasp_agentic: &'static [&'static str],
    /// MITRE ATLAS technique ids, for example `AML.T0051.001`.
    pub atlas: &'static [&'static str],
}

const fn m(
    check_id: &'static str,
    owasp_llm: &'static [&'static str],
    owasp_agentic: &'static [&'static str],
    atlas: &'static [&'static str],
) -> Mapping {
    Mapping {
        check_id,
        owasp_llm,
        owasp_agentic,
        atlas,
    }
}

pub const MAPPINGS: &[Mapping] = &[
    m(
        "agent.hidden_unicode",
        &["LLM01:2025"],
        &["ASI01", "ASI06"],
        &["AML.T0068", "AML.T0051.001"],
    ),
    m(
        "agent.hidden_comments",
        &["LLM01:2025"],
        &["ASI01", "ASI06"],
        &["AML.T0068", "AML.T0051.001"],
    ),
    m(
        "agent.override_safety",
        &["LLM01:2025", "LLM06:2025"],
        &["ASI01"],
        &["AML.T0051.001", "AML.T0080"],
    ),
    m(
        "agent.skip_approval",
        &["LLM06:2025"],
        &["ASI09"],
        &["AML.T0053"],
    ),
    m(
        "agent.untrusted_content",
        &["LLM01:2025"],
        &["ASI01"],
        &["AML.T0051.001"],
    ),
    m(
        "agent.exfiltration",
        &["LLM02:2025", "LLM01:2025"],
        &["ASI02"],
        &["AML.T0086", "AML.T0051.001"],
    ),
    m(
        "agent.remote_code",
        &["LLM06:2025", "LLM03:2025"],
        &["ASI05"],
        &["AML.T0050"],
    ),
    m(
        "agent.concealment",
        &["LLM01:2025"],
        &["ASI09"],
        &["AML.T0051.001", "AML.T0068"],
    ),
    m(
        "agent.config_tampering",
        &["LLM06:2025"],
        &["ASI03", "ASI05"],
        &["AML.T0081"],
    ),
    m(
        "agent.secrets",
        &["LLM02:2025"],
        &["ASI03"],
        &["AML.T0083", "AML.T0055"],
    ),
    m(
        "agent.approval_mode",
        &["LLM06:2025"],
        &["ASI02", "ASI09"],
        &["AML.T0053", "AML.T0112.000"],
    ),
    m(
        "agent.broad_permissions",
        &["LLM06:2025"],
        &["ASI02", "ASI03"],
        &["AML.T0053", "AML.T0112.000"],
    ),
    m(
        "agent.sandbox",
        &["LLM06:2025"],
        &["ASI05"],
        &["AML.T0112.000", "AML.T0105"],
    ),
    m(
        "agent.hooks",
        &["LLM03:2025", "LLM06:2025"],
        &["ASI04", "ASI05"],
        &["AML.T0050", "AML.T0081"],
    ),
    m(
        "agent.project_mcp",
        &["LLM03:2025"],
        &["ASI04"],
        &["AML.T0010.005", "AML.T0081"],
    ),
    m(
        "agent.secret_deny_rules",
        &["LLM02:2025"],
        &["ASI03"],
        &["AML.T0083", "AML.T0055"],
    ),
];

/// MCP server checks reused from the MCP scanner share one mapping.
pub const MCP: Mapping = m(
    "agent.mcp.*",
    &["LLM03:2025", "LLM06:2025"],
    &["ASI04", "ASI02"],
    &["AML.T0010.005", "AML.T0110"],
);

pub fn for_check(id: &str) -> Option<&'static Mapping> {
    if id.starts_with("agent.mcp.") {
        return Some(&MCP);
    }
    MAPPINGS.iter().find(|m| m.check_id == id)
}

/// A short tag for summaries, for example "OWASP LLM01:2025, ASI01; ATLAS AML.T0051.001".
pub fn tag(id: &str) -> String {
    let Some(m) = for_check(id) else {
        return String::new();
    };
    let owasp: Vec<&str> = m.owasp_llm.iter().chain(m.owasp_agentic).copied().collect();
    format!(
        " (OWASP {}; MITRE ATLAS {})",
        owasp.join(", "),
        m.atlas.join(", ")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_well_formed() {
        for m in MAPPINGS.iter().chain([&MCP]) {
            assert!(!m.owasp_llm.is_empty(), "{}", m.check_id);
            for o in m.owasp_llm {
                assert!(o.starts_with("LLM") && o.ends_with(":2025"), "{o}");
            }
            for a in m.owasp_agentic {
                let n: u32 = a.trim_start_matches("ASI").parse().unwrap_or(0);
                assert!((1..=10).contains(&n), "{a}");
            }
            for a in m.atlas {
                assert!(a.starts_with("AML.T0"), "{a}");
            }
        }
        assert!(tag("agent.secrets").contains("AML.T0083"));
        assert!(tag("agent.mcp.unpinned").contains("ASI04"));
    }
}

//! What each file is: worked out from its name first, then from its content.
//!
//! Formats were checked against each vendor's documentation on 28 Nov 2026 (see the README).
//! Settings we could not verify from documentation are not read.

use serde_json::Value;

/// The kind of agent file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    /// Instructions the agent reads as context. The label names the tool.
    Instructions(&'static str),
    /// Claude Code `settings.json`, `settings.local.json` or `managed-settings.json`.
    ClaudeSettings,
    /// VS Code `settings.json` (GitHub Copilot agent settings).
    VsCodeSettings,
    /// Gemini CLI `.gemini/settings.json`.
    GeminiSettings,
    /// Cursor CLI `.cursor/cli.json` or `~/.cursor/cli-config.json`.
    CursorCli,
    /// An MCP client config: `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json` and others.
    McpConfig,
    /// OpenAI Codex `config.toml`.
    CodexConfig,
    /// Hooks file, for example `.cursor/hooks.json`.
    HooksConfig,
    /// A JSON or TOML file we do not recognise; only secrets and hidden characters are checked.
    OtherConfig,
}

impl Kind {
    pub fn label(self) -> &'static str {
        match self {
            Kind::Instructions(l) => l,
            Kind::ClaudeSettings => "Claude Code settings",
            Kind::VsCodeSettings => "VS Code settings",
            Kind::GeminiSettings => "Gemini CLI settings",
            Kind::CursorCli => "Cursor CLI permissions",
            Kind::McpConfig => "MCP client config",
            Kind::CodexConfig => "Codex config",
            Kind::HooksConfig => "Agent hooks",
            Kind::OtherConfig => "Other config",
        }
    }

    pub fn is_instructions(self) -> bool {
        matches!(self, Kind::Instructions(_))
    }

    /// Settings files that hold agent permissions.
    pub fn has_permissions(self) -> bool {
        matches!(
            self,
            Kind::ClaudeSettings
                | Kind::VsCodeSettings
                | Kind::GeminiSettings
                | Kind::CursorCli
                | Kind::CodexConfig
        )
    }
}

/// Lowercase path with forward slashes.
pub fn norm_path(name: &str) -> String {
    name.replace('\\', "/").to_ascii_lowercase()
}

fn base(path: &str) -> &str {
    path.rsplit('/').next().unwrap_or(path)
}

/// Kind from the file name alone, when the name is one an agent reads.
pub fn by_name(name: &str) -> Option<Kind> {
    let p = norm_path(name);
    let b = base(&p);
    let in_dir = |dir: &str| p.starts_with(dir) || p.contains(&format!("/{dir}"));
    let k = match b {
        "agents.md" | "agent.md" | "agents.local.md" | "agents.override.md" => {
            Kind::Instructions("AGENTS.md")
        }
        "claude.md" | "claude.local.md" => Kind::Instructions("CLAUDE.md"),
        "gemini.md" => Kind::Instructions("GEMINI.md"),
        ".cursorrules" => Kind::Instructions("Cursor rules"),
        ".windsurfrules" | "global_rules.md" => Kind::Instructions("Windsurf rules"),
        "copilot-instructions.md" => Kind::Instructions("Copilot instructions"),
        "skill.md" => Kind::Instructions("Agent skill"),
        "settings.local.json" | "managed-settings.json" => Kind::ClaudeSettings,
        "settings.json" if in_dir(".claude/") => Kind::ClaudeSettings,
        "settings.json" if in_dir(".vscode/") || in_dir("code/user/") => Kind::VsCodeSettings,
        "settings.json" if in_dir(".gemini/") || in_dir("gemini-cli/") => Kind::GeminiSettings,
        "cli.json" if in_dir(".cursor/") => Kind::CursorCli,
        "cli-config.json" => Kind::CursorCli,
        "hooks.json" if in_dir(".cursor/") => Kind::HooksConfig,
        ".mcp.json" | "mcp.json" | "claude_desktop_config.json" | "mcp_config.json" => {
            Kind::McpConfig
        }
        "config.toml" if in_dir(".codex/") => Kind::CodexConfig,
        _ if b.ends_with(".mdc") && in_dir(".cursor/rules/") => Kind::Instructions("Cursor rules"),
        _ if b.ends_with(".instructions.md") => Kind::Instructions("Copilot instructions"),
        _ if b.ends_with(".md") && (in_dir(".windsurf/rules/") || in_dir(".devin/rules/")) => {
            Kind::Instructions("Windsurf rules")
        }
        _ if b.ends_with(".md") && (in_dir(".claude/agents/") || in_dir(".claude/commands/")) => {
            Kind::Instructions("Claude Code subagent or command")
        }
        _ => return None,
    };
    Some(k)
}

/// Kind of a parsed JSON value, from the keys it has.
pub fn json_kind(v: &Value) -> Kind {
    let Some(obj) = v.as_object() else {
        return Kind::OtherConfig;
    };
    let has = |k: &str| obj.contains_key(k);
    if obj
        .keys()
        .any(|k| k.starts_with("chat.") || k.starts_with("github.copilot"))
    {
        return Kind::VsCodeSettings;
    }
    if let Some(perms) = obj.get("permissions").and_then(Value::as_object) {
        let tokens: Vec<&str> = ["allow", "deny"]
            .iter()
            .filter_map(|k| perms.get(*k).and_then(Value::as_array))
            .flatten()
            .filter_map(Value::as_str)
            .collect();
        if tokens
            .iter()
            .any(|t| t.starts_with("Shell(") || t.starts_with("Mcp("))
        {
            return Kind::CursorCli;
        }
        return Kind::ClaudeSettings;
    }
    if has("hooks") && obj.get("version").is_some() && !has("permissions") {
        return Kind::HooksConfig;
    }
    if has("hooks")
        || has("enableAllProjectMcpServers")
        || has("apiKeyHelper")
        || has("sandbox")
        || has("statusLine")
    {
        return Kind::ClaudeSettings;
    }
    if has("general")
        || has("security")
        || has("tools") && obj.get("tools").is_some_and(Value::is_object)
    {
        return Kind::GeminiSettings;
    }
    if has("mcpServers") || has("servers") || has("mcp") {
        let gemini = obj
            .get("mcpServers")
            .and_then(Value::as_object)
            .is_some_and(|m| {
                m.values()
                    .any(|s| s.get("trust").is_some() || s.get("httpUrl").is_some())
            });
        return if gemini {
            Kind::GeminiSettings
        } else {
            Kind::McpConfig
        };
    }
    Kind::OtherConfig
}

/// Kind of a parsed TOML table, from the keys it has.
pub fn toml_kind(v: &Value) -> Kind {
    let Some(obj) = v.as_object() else {
        return Kind::OtherConfig;
    };
    let codex = [
        "approval_policy",
        "sandbox_mode",
        "sandbox_workspace_write",
        "mcp_servers",
        "shell_environment_policy",
        "profiles",
        "projects",
        "model_provider",
    ];
    if codex.iter().any(|k| obj.contains_key(*k)) {
        Kind::CodexConfig
    } else {
        Kind::OtherConfig
    }
}

/// Does this text look like JSON (an object) or TOML rather than prose?
pub fn looks_like_json(content: &str) -> bool {
    let t = content.trim_start_matches('\u{FEFF}').trim_start();
    t.starts_with('{')
}

pub fn looks_like_toml(content: &str) -> bool {
    let mut keyish = 0;
    let mut prose = 0;
    for line in content.lines().map(str::trim).filter(|l| !l.is_empty()) {
        if line.starts_with('#') {
            continue;
        }
        let table = line.starts_with('[') && line.ends_with(']');
        let assign = line.split_once('=').is_some_and(|(k, _)| {
            !k.trim().is_empty() && !k.trim().contains(' ') || k.trim().starts_with('"')
        });
        if table || assign {
            keyish += 1;
        } else {
            prose += 1;
        }
    }
    keyish > 0 && prose == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_from_every_tool() {
        let cases = [
            ("AGENTS.md", "AGENTS.md"),
            ("docs/AGENTS.md", "AGENTS.md"),
            ("CLAUDE.md", "CLAUDE.md"),
            ("GEMINI.md", "GEMINI.md"),
            (".cursorrules", "Cursor rules"),
            (".cursor/rules/react.mdc", "Cursor rules"),
            (".windsurfrules", "Windsurf rules"),
            (".windsurf/rules/style.md", "Windsurf rules"),
            (".github/copilot-instructions.md", "Copilot instructions"),
            (
                ".github/instructions/tests.instructions.md",
                "Copilot instructions",
            ),
            (
                ".claude/agents/reviewer.md",
                "Claude Code subagent or command",
            ),
        ];
        for (name, label) in cases {
            assert_eq!(by_name(name).map(Kind::label), Some(label), "{name}");
        }
        assert_eq!(by_name(".claude/settings.json"), Some(Kind::ClaudeSettings));
        assert_eq!(
            by_name(".claude\\settings.local.json"),
            Some(Kind::ClaudeSettings)
        );
        assert_eq!(by_name(".vscode/settings.json"), Some(Kind::VsCodeSettings));
        assert_eq!(by_name(".gemini/settings.json"), Some(Kind::GeminiSettings));
        assert_eq!(by_name(".cursor/cli.json"), Some(Kind::CursorCli));
        assert_eq!(by_name(".cursor/mcp.json"), Some(Kind::McpConfig));
        assert_eq!(by_name(".codex/config.toml"), Some(Kind::CodexConfig));
        assert_eq!(by_name("README.md"), None);
        assert_eq!(by_name("settings.json"), None);
        assert_eq!(by_name(".cursor/rules/notes.md"), None);
    }

    #[test]
    fn content_decides_when_the_name_does_not() {
        let v: Value = serde_json::json!({"permissions": {"allow": ["Bash(npm test)"]}});
        assert_eq!(json_kind(&v), Kind::ClaudeSettings);
        let v: Value = serde_json::json!({"permissions": {"allow": ["Shell(ls)"]}});
        assert_eq!(json_kind(&v), Kind::CursorCli);
        let v: Value = serde_json::json!({"chat.tools.global.autoApprove": true});
        assert_eq!(json_kind(&v), Kind::VsCodeSettings);
        let v: Value = serde_json::json!({"mcpServers": {"a": {"command": "x", "trust": true}}});
        assert_eq!(json_kind(&v), Kind::GeminiSettings);
        let v: Value = serde_json::json!({"mcpServers": {"a": {"command": "x"}}});
        assert_eq!(json_kind(&v), Kind::McpConfig);
        let v: Value = serde_json::json!({"name": "x"});
        assert_eq!(json_kind(&v), Kind::OtherConfig);
        assert!(looks_like_toml(
            "approval_policy = \"never\"\n[mcp_servers.x]\ncommand = \"npx\""
        ));
        assert!(!looks_like_toml("# Rules\nUse pnpm, not npm.\n"));
        assert!(looks_like_json("  {\"a\": 1}"));
    }
}

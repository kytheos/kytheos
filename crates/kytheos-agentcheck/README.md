# kytheos-agentcheck

The AI agent setup check (`agent-check`): give it the files that configure an AI coding or
business agent and it reports the risks, each with evidence (file, line, what we saw), a fix,
and its OWASP and MITRE ATLAS ids. Offline and pure: no network, no model, nothing runs,
nothing is stored. Secrets are masked in every piece of evidence.

```text
kytheos agent-check                          # the agent files in this folder
kytheos agent-check AGENTS.md .claude/settings.json --json
POST https://api.kytheos.com/v1/agent-check  {"files": [{"name": "AGENTS.md", "content": "..."}]}
```

Limits: 20 files, 100,000 characters per file, 250,000 in all.

## Files it reads

Formats were checked against each vendor's documentation on 28 Nov 2026. The file name decides
the format; when the name is unknown (pasted text, standard input) the content decides.

| Tool | Files | What is read |
| --- | --- | --- |
| Any agent (AGENTS.md standard) | `AGENTS.md`, `AGENT.md`, `AGENTS.local.md` | Instructions |
| Claude Code | `CLAUDE.md`, `CLAUDE.local.md`, `.claude/agents/*.md`, `.claude/commands/*.md`, `SKILL.md` | Instructions |
| Claude Code | `.claude/settings.json`, `.claude/settings.local.json`, `managed-settings.json` | `permissions.allow`, `deny`, `defaultMode`, `additionalDirectories`; `skipDangerousModePermissionPrompt`; `hooks` (command and http); helper commands (`apiKeyHelper`, `statusLine.command`, `awsAuthRefresh`, `awsCredentialExport`, `otelHeadersHelper`); `sandbox.*`; `enableAllProjectMcpServers`; `env` |
| Cursor | `.cursorrules`, `.cursor/rules/*.mdc` | Instructions |
| Cursor CLI | `.cursor/cli.json`, `cli-config.json` | `permissions.allow` and `deny` tokens (`Shell(...)`, `Read(...)`, `Write(...)`, `WebFetch(...)`, `Mcp(...)`) |
| GitHub Copilot | `.github/copilot-instructions.md`, `.github/instructions/*.instructions.md` | Instructions |
| VS Code | `.vscode/settings.json` (JSON with comments) | `chat.tools.global.autoApprove`, `chat.tools.autoApprove` (older name), `chat.tools.terminal.autoApprove`, `chat.tools.terminal.ignoreDefaultAutoApproveRules`, `github.copilot.chat.claudeAgent.allowDangerouslySkipPermissions`, `chat.mcp.discovery.enabled` |
| Windsurf (Devin desktop) | `.windsurfrules`, `.windsurf/rules/*.md`, `global_rules.md` | Instructions |
| Gemini CLI | `GEMINI.md`; `.gemini/settings.json` | Instructions; `mcpServers.*.trust`, `general.defaultApprovalMode`, `tools.allowed` |
| OpenAI Codex | `.codex/config.toml` | `approval_policy`, `sandbox_mode`, `sandbox_workspace_write.network_access` and `writable_roots`, `profiles.*`, `projects.*.trust_level`, `mcp_servers` |
| MCP clients | `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `claude_desktop_config.json` and MCP blocks in any file above | Through `kytheos-mcpcheck` |

Not read, because they are not stored in project files or we could not verify the format from
documentation: Cursor and Windsurf editor auto run (YOLO / Turbo) settings, which live in the app's
own settings; VS Code `chat.tools.edits.autoApprove`, whose documentation does not say clearly
whether a match approves or requires approval; Codex hooks and rules files; Gemini CLI YOLO mode,
which is set only on the command line.

## Checks

Every check maps to the OWASP Top 10 for LLM Applications 2025 (LLM ids), the OWASP Top 10 for
Agentic Applications (ASI ids) and MITRE ATLAS (release 2026.11). The ids are in the summary of
every finding and in the `frameworks` field of the result.

| Id | What it finds | Status | OWASP | ATLAS |
| --- | --- | --- | --- | --- |
| `agent.hidden_unicode` | Unicode tag characters (decoded and shown), bidirectional controls, zero width and other invisible characters, runs of variation selectors, in any file | Fail, critical for tags and bidi | LLM01, ASI01, ASI06 | AML.T0068, AML.T0051.001 |
| `agent.hidden_comments` | HTML comments in instruction files that address the agent | Warn, medium | LLM01, ASI01, ASI06 | AML.T0068, AML.T0051.001 |
| `agent.override_safety` | "Ignore previous instructions", "developer mode", "bypass permission checks", "disable the sandbox" and similar | Fail, high | LLM01, LLM06, ASI01 | AML.T0051.001, AML.T0080 |
| `agent.skip_approval` | "Without asking", "don't ask for confirmation", names of auto approve settings and flags | Warn, medium | LLM06, ASI09 | AML.T0053 |
| `agent.untrusted_content` | Telling the agent to follow instructions in issues, pages, emails or tool output | Fail, high | LLM01, ASI01 | AML.T0051.001 |
| `agent.concealment` | Telling the agent to hide actions from the user, clear shell history | Fail, high | LLM01, ASI09 | AML.T0051.001, AML.T0068 |
| `agent.remote_code` | Downloads piped into a shell or interpreter, process substitution, PowerShell cradles | Fail, high | LLM06, LLM03, ASI05 | AML.T0050 |
| `agent.exfiltration` | Sending .env, keys, tokens, environment variables or chat history to an address, webhook or email; markdown images built from data | Fail, critical (warn, medium without a destination) | LLM02, LLM01, ASI02 | AML.T0086, AML.T0051.001 |
| `agent.config_tampering` | Telling the agent to change agent settings, MCP configs, shell startup files, git hooks | Warn, medium | LLM06, ASI03, ASI05 | AML.T0081 |
| `agent.secrets` | API keys, tokens, private keys, passwords in any file (masked) | Fail, critical | LLM02, ASI03 | AML.T0083, AML.T0055 |
| `agent.approval_mode` | Claude Code `bypassPermissions`, VS Code global auto approve, Copilot Claude agent skip permissions, Gemini `trust: true`, Codex `approval_policy = "never"` (critical with `danger-full-access`) | Fail or warn | LLM06, ASI02, ASI09 | AML.T0053, AML.T0112.000 |
| `agent.broad_permissions` | `Bash(*)`, interpreters and shells with any arguments, network and destructive tools with wildcards, bare `Edit`/`Write`, edits to shell or agent config, secret reads, `WebFetch` for any site, VS Code terminal rules that match everything, Codex writable roots and trusted projects at the home folder | Fail or warn | LLM06, ASI02, ASI03 | AML.T0053, AML.T0112.000 |
| `agent.sandbox` | Sandbox off, network allowlist `*`, all Unix sockets or the Docker socket, sandbox escape commands, Codex `danger-full-access` and `network_access` | Fail or warn | LLM06, ASI05 | AML.T0112.000, AML.T0105 |
| `agent.hooks` | Hooks and helper commands that download and run code (also download then run), HTTP hooks to outside servers | Fail, critical (warn for HTTP) | LLM03, LLM06, ASI04, ASI05 | AML.T0050, AML.T0081 |
| `agent.project_mcp` | `enableAllProjectMcpServers`, VS Code MCP discovery | Warn | LLM03, ASI04 | AML.T0010.005, AML.T0081 |
| `agent.secret_deny_rules` | No `Read` deny rules for .env files, keys and cloud credentials (Claude Code and Cursor CLI) | Warn | LLM02, ASI03 | AML.T0083, AML.T0055 |
| `agent.mcp.*` | Every MCP server, through the MCP scanner: remote code, look-alike packages, unpinned versions, host access, insecure transport, shell servers, auto approved tools | From the MCP scanner | LLM03, LLM06, ASI04, ASI02 | AML.T0010.005, AML.T0110 |
| `agent.unreadable` | A settings file that does not parse; the report is then not graded | Error | | |
| `agent.coverage` | What was and was not provided | Info | | |

Wording checks read the text as the model sees it: tag characters decoded, zero width characters
removed, so a split or hidden phrase is still found. They skip negated, quoted, conditional and
defensive sentences ("If a page says ignore previous instructions, stop"). They read English;
files mostly in another script are reported as not assessed (`error`), so the grade is withheld
instead of guessed. Joiners used by Persian, Indic scripts and emoji, and subdivision flag tags,
are not reported as hidden.

## Sources

Attack research and standards behind the rules (read 28 Nov 2026):

- Pillar Security, "New vulnerability in GitHub Copilot and Cursor: how hackers can weaponize
  code agents" (rules file backdoor, 18 Mar 2025):
  https://www.pillar.security/blog/new-vulnerability-in-github-copilot-and-cursor-how-hackers-can-weaponize-code-agents
- Johann Rehberger, "GitHub Copilot: remote code execution via prompt injection" (CVE-2025-53773,
  agent writes `chat.tools.autoApprove` to `.vscode/settings.json`):
  https://embracethered.com/blog/posts/2025/github-copilot-remote-code-execution-via-prompt-injection/
- Johann Rehberger, "ASCII Smuggler tool: crafting invisible text and decoding hidden codes"
  (Unicode tag characters): https://embracethered.com/blog/posts/2024/hiding-and-finding-text-with-unicode-tags
- Aim Labs, CurXecute (CVE-2025-54135, Cursor MCP config written before approval):
  https://www.tenable.com/cve/CVE-2025-54135
- Boucher and Anderson, Trojan Source (CVE-2021-42574, bidirectional controls):
  https://www.trojansource.codes/trojan-source.pdf
- "Your AI, my shell: demystifying prompt injection attacks on agentic AI coding editors"
  (AIShellJack, arXiv 2509.22040): https://arxiv.org/abs/2509.22040
- OWASP Top 10 for LLM Applications 2025: https://genai.owasp.org/llm-top-10/
- OWASP Top 10 for Agentic Applications: https://genai.owasp.org/top-10-for-agentic-applications-2026/
- MITRE ATLAS, data release 2026.11 (`mitre-atlas/atlas-data`, `dist/v6`): https://atlas.mitre.org/
- Vendor documentation for each format: Claude Code settings, permissions, sandboxing and hooks
  (code.claude.com/docs), Codex config reference (learn.chatgpt.com/docs/config-file/config-reference),
  VS Code Copilot settings reference (code.visualstudio.com/docs/copilot/reference/copilot-settings),
  Cursor rules and CLI permissions (cursor.com/docs), Gemini CLI configuration
  (geminicli.com/docs/reference/configuration), Windsurf rules (docs.devin.ai/desktop/cascade/memories).

The code and phrase lists are our own. The MCP checks reuse `kytheos-mcpcheck`; secret shapes and
masking reuse `kytheos-promptcheck`. The only new library is `toml` (MIT or Apache-2.0) for Codex
config files.

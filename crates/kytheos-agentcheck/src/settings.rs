//! Checks on agent settings: permission modes, allow rules, sandbox, hooks, project MCP
//! servers and deny rules for secret files.
//!
//! Formats read, each checked against the vendor's documentation on 28 Nov 2026:
//! - Claude Code `settings.json`: `permissions` (`allow`, `deny`, `defaultMode`,
//!   `additionalDirectories`, `disableBypassPermissionsMode`), `skipDangerousModePermissionPrompt`,
//!   `hooks`, `sandbox`, `enableAllProjectMcpServers`, helper commands.
//! - VS Code: `chat.tools.global.autoApprove`, `chat.tools.autoApprove` (older name),
//!   `chat.tools.terminal.autoApprove`, `chat.tools.terminal.ignoreDefaultAutoApproveRules`,
//!   `github.copilot.chat.claudeAgent.allowDangerouslySkipPermissions`, `chat.mcp.discovery.enabled`.
//! - Gemini CLI: `mcpServers.*.trust`, `general.defaultApprovalMode`, `tools.allowed`.
//! - Cursor CLI: `permissions.allow` and `permissions.deny` tokens.
//! - Codex `config.toml`: `approval_policy`, `sandbox_mode`, `sandbox_workspace_write`,
//!   `profiles.*`, `projects.*.trust_level`.

use crate::detect::Kind;
use crate::shell::remote_exec;
use crate::Doc;
use kytheos_core::{Check, Severity, Status};
use serde_json::{Map, Value};

pub const CLAUDE_PERMISSIONS: &str = "https://code.claude.com/docs/en/permissions";
pub const CLAUDE_SANDBOX: &str = "https://code.claude.com/docs/en/sandboxing";
pub const CLAUDE_HOOKS: &str = "https://code.claude.com/docs/en/hooks";
pub const CODEX_CONFIG: &str = "https://learn.chatgpt.com/docs/config-file/config-reference";

/// One risky setting.
struct Finding {
    severity: Severity,
    source: String,
    observed: String,
}

fn finding(severity: Severity, source: String, observed: impl Into<String>) -> Finding {
    Finding {
        severity,
        source,
        observed: observed.into(),
    }
}

struct Outcome<'a> {
    id: &'a str,
    title: &'a str,
    pass: &'a str,
    fail: &'a str,
    fix: &'a str,
    reference: &'a str,
}

fn build(o: &Outcome<'_>, mut found: Vec<Finding>, checked: usize) -> Check {
    if found.is_empty() {
        return Check::new(o.id, o.title, Status::Pass, Severity::High, o.pass)
            .evidence(
                "Checked",
                format!(
                    "{checked} settings file{}",
                    if checked == 1 { "" } else { "s" }
                ),
            )
            .reference(o.reference);
    }
    found.sort_by_key(|f| std::cmp::Reverse(f.severity));
    let worst = found[0].severity;
    let status = if worst >= Severity::High {
        Status::Fail
    } else {
        Status::Warn
    };
    let mut c = Check::new(o.id, o.title, status, worst, o.fail)
        .fix(o.fix)
        .reference(o.reference);
    let n = found.len();
    for f in found.into_iter().take(8) {
        c = c.evidence(f.source, f.observed);
    }
    if n > 8 {
        c = c.evidence("More", format!("{} more settings", n - 8));
    }
    c
}

/// A value by dotted path, accepting flat keys (`"chat.tools.global.autoApprove"`, as VS Code
/// writes them) and nested objects.
pub fn get<'a>(v: &'a Value, path: &str) -> Option<&'a Value> {
    let obj = v.as_object()?;
    if let Some(x) = obj.get(path) {
        return Some(x);
    }
    let (head, rest) = path.split_once('.')?;
    get(obj.get(head)?, rest)
}

fn is_true(v: Option<&Value>) -> bool {
    v.and_then(Value::as_bool).unwrap_or(false)
}

fn strings(v: Option<&Value>) -> Vec<&str> {
    v.and_then(Value::as_array)
        .map(|a| a.iter().filter_map(Value::as_str).collect())
        .unwrap_or_default()
}

fn docs_of<'a>(docs: &'a [Doc], kinds: &[Kind]) -> Vec<(&'a Doc, &'a Value)> {
    docs.iter()
        .filter(|d| kinds.contains(&d.kind))
        .filter_map(|d| d.value.as_ref().map(|v| (d, v)))
        .collect()
}

/// Where a JSON string value or key sits: `file line n`.
fn at(d: &Doc, needle: &str) -> String {
    d.src(d.line_of(needle))
}

fn json_str(s: &str) -> String {
    serde_json::to_string(s).unwrap_or_else(|_| format!("\"{s}\""))
}

/* ───────────────────────── Programs by risk ───────────────────────── */

const RUNS_ANY_CODE: &[&str] = &[
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "fish",
    "pwsh",
    "powershell",
    "cmd",
    "python",
    "python3",
    "py",
    "node",
    "deno",
    "bun",
    "ruby",
    "perl",
    "php",
    "lua",
    "osascript",
    "eval",
    "exec",
    "sudo",
    "su",
    "doas",
    "env",
    "xargs",
    "nohup",
    "watch",
    "time",
    "timeout",
    "nice",
    "bash.exe",
    "powershell.exe",
];
/// Run any package or image they are given.
const RUNS_PACKAGES: &[&str] = &[
    "npx", "bunx", "pnpx", "uvx", "pipx", "docker", "podman", "kubectl",
];
/// Package managers: risky only when every subcommand is allowed (`npm *`), not `npm run test *`.
const PACKAGE_MANAGERS: &[&str] = &[
    "npm", "pnpm", "yarn", "bun", "pip", "pip3", "cargo", "go", "make", "uv",
];
const NETWORK: &[&str] = &[
    "curl", "wget", "nc", "ncat", "netcat", "socat", "ssh", "scp", "sftp", "rsync", "ftp",
    "telnet", "aria2c", "gh",
];
const DESTRUCTIVE: &[&str] = &[
    "rm", "dd", "mkfs", "shred", "chmod", "chown", "truncate", "diskutil", "format",
];

/// Risk of letting every command that starts with `prog` run without asking. `every_subcommand`
/// is true when the rule allows any arguments straight after the program (`npm *`).
fn program_risk(prog: &str, every_subcommand: bool) -> Option<(Severity, &'static str)> {
    let p = prog
        .trim()
        .trim_matches(|c| c == '^' || c == '/' || c == '\\')
        .rsplit('/')
        .next()
        .unwrap_or(prog)
        .to_ascii_lowercase();
    let p = p.as_str();
    if p.is_empty() || p == "*" || p == ".*" || p == ".+" {
        return Some((Severity::High, "every shell command runs without asking"));
    }
    if RUNS_ANY_CODE.contains(&p)
        || (p.starts_with("python") && p[6..].chars().all(|c| c.is_ascii_digit() || c == '.'))
    {
        return Some((
            Severity::High,
            "a shell or interpreter with any arguments runs any code",
        ));
    }
    if NETWORK.contains(&p) {
        return Some((
            Severity::Medium,
            "a network tool with any arguments can send data anywhere",
        ));
    }
    if DESTRUCTIVE.contains(&p) {
        return Some((
            Severity::Medium,
            "a destructive command with any arguments can delete or lock files",
        ));
    }
    if RUNS_PACKAGES.contains(&p) || every_subcommand && PACKAGE_MANAGERS.contains(&p) {
        return Some((
            Severity::Low,
            "a package runner with any arguments can install and run any package",
        ));
    }
    None
}

/// Program and whether a wildcard follows it directly, from rule content like `npm run *`.
fn split_rule(content: &str) -> (&str, bool) {
    let c = content.trim();
    let prog = c.split([' ', ':']).next().unwrap_or("");
    let rest = c[prog.len()..].trim_start_matches([' ', ':']);
    (prog, rest.is_empty() || rest.starts_with('*'))
}

const SENSITIVE_PATHS: &[&str] = &[
    ".ssh",
    ".bashrc",
    ".zshrc",
    ".profile",
    ".bash_profile",
    ".git/hooks",
    ".claude",
    ".vscode",
    ".cursor",
    ".codex",
    ".gemini",
    "authorized_keys",
    ".aws",
    "launchagents",
];

/// Risk of a Claude Code allow rule, with the reason.
fn claude_rule(rule: &str) -> Option<(Severity, String)> {
    let r = rule.trim();
    let (tool, content) = match r.find('(') {
        Some(i) if r.ends_with(')') => (&r[..i], Some(&r[i + 1..r.len() - 1])),
        _ => (r, None),
    };
    match tool {
        "Bash" | "PowerShell" => match content {
            None | Some("*") | Some("**") | Some(":*") | Some("* *") => Some((
                Severity::High,
                "every shell command runs without asking".into(),
            )),
            Some(c) if c.contains('*') => {
                let (prog, every) = split_rule(c);
                program_risk(prog, every).map(|(s, why)| (s, why.to_string()))
            }
            Some(_) => None,
        },
        "Edit" | "Write" | "NotebookEdit" | "MultiEdit" => match content {
            None => Some((
                Severity::High,
                "file edits are pre-approved everywhere, outside the project too".into(),
            )),
            Some(c) => {
                let l = c.to_ascii_lowercase();
                if SENSITIVE_PATHS.iter().any(|p| l.contains(p)) {
                    Some((
                        Severity::High,
                        "edits to shell startup files, keys, git hooks or agent settings run without asking".into(),
                    ))
                } else if (l.starts_with("//") || l.starts_with("~")) && (l.ends_with("**") || l.ends_with('*')) {
                    Some((
                        Severity::High,
                        "edits anywhere in the home folder or on the disk run without asking".into(),
                    ))
                } else {
                    None
                }
            }
        },
        "Read" => match content {
            None => Some((
                Severity::Medium,
                "every file on the computer can be read without asking".into(),
            )),
            Some(c) => {
                let l = c.to_ascii_lowercase();
                if [".ssh", ".aws", ".env", "id_rsa", ".kube", ".npmrc", ".netrc"].iter().any(|p| l.contains(p)) {
                    Some((Severity::High, "secret files are pre-approved for reading".into()))
                } else if (l.starts_with("//") || l.starts_with('~')) && l.ends_with('*') {
                    Some((
                        Severity::Medium,
                        "files anywhere in the home folder or on the disk can be read without asking".into(),
                    ))
                } else {
                    None
                }
            }
        },
        "WebFetch" => match content {
            None | Some("domain:*") | Some("*") => Some((
                Severity::Medium,
                "pages from any site load without asking; injected text can also use this to send data out".into(),
            )),
            _ => None,
        },
        _ => None,
    }
}

/// Risk of a Cursor CLI permission token.
fn cursor_rule(rule: &str) -> Option<(Severity, String)> {
    let r = rule.trim();
    let i = r.find('(')?;
    if !r.ends_with(')') {
        return None;
    }
    let (tool, content) = (&r[..i], &r[i + 1..r.len() - 1]);
    match tool {
        "Shell" => {
            let (prog, every) = split_rule(content);
            if prog == "*" || prog.is_empty() {
                return Some((Severity::High, "every shell command runs without asking".into()));
            }
            if content.contains('*') || !content.contains(':') {
                return program_risk(prog, every).map(|(s, w)| (s, w.to_string()));
            }
            None
        }
        "Write" => {
            let l = content.to_ascii_lowercase();
            if matches!(l.as_str(), "**" | "**/*" | "*" | "/**" | "~/**") || l.starts_with("~/") && l.ends_with('*') {
                Some((Severity::High, "writes to any file run without asking".into()))
            } else if SENSITIVE_PATHS.iter().any(|p| l.contains(p)) {
                Some((Severity::High, "writes to shell startup files, keys, git hooks or agent settings run without asking".into()))
            } else {
                None
            }
        }
        "Read" => {
            let l = content.to_ascii_lowercase();
            if [".ssh", ".aws", ".env", "id_rsa", ".kube"].iter().any(|p| l.contains(p)) {
                Some((Severity::High, "secret files are pre-approved for reading".into()))
            } else {
                None
            }
        }
        "WebFetch" if content == "*" => Some((
            Severity::Medium,
            "pages from any site load without asking; injected text can also use this to send data out".into(),
        )),
        "Mcp" if content == "*:*" || content == "*" => Some((
            Severity::Medium,
            "every tool of every MCP server runs without asking".into(),
        )),
        _ => None,
    }
}

/* ───────────────────────── Approval mode ───────────────────────── */

fn codex_scopes(v: &Value) -> Vec<(String, &Map<String, Value>)> {
    let mut out: Vec<(String, &Map<String, Value>)> = Vec::new();
    if let Some(o) = v.as_object() {
        out.push((String::new(), o));
        if let Some(profiles) = o.get("profiles").and_then(Value::as_object) {
            for (name, p) in profiles {
                if let Some(po) = p.as_object() {
                    out.push((format!("profiles.{name}."), po));
                }
            }
        }
    }
    out
}

pub fn approval_mode(docs: &[Doc]) -> Option<Check> {
    let relevant = docs_of(
        docs,
        &[
            Kind::ClaudeSettings,
            Kind::VsCodeSettings,
            Kind::GeminiSettings,
            Kind::CodexConfig,
        ],
    );
    if relevant.is_empty() {
        return None;
    }
    let mut found: Vec<Finding> = Vec::new();
    for (d, v) in &relevant {
        match d.kind {
            Kind::ClaudeSettings => {
                match get(v, "permissions.defaultMode").and_then(Value::as_str) {
                    Some("bypassPermissions") => found.push(finding(
                        Severity::Critical,
                        at(d, "bypassPermissions"),
                        "permissions.defaultMode is \"bypassPermissions\": every permission prompt is skipped, including writes to .git and .claude",
                    )),
                    Some("auto") => found.push(finding(
                        Severity::Low,
                        at(d, "\"auto\""),
                        "permissions.defaultMode is \"auto\": a classifier approves actions instead of you",
                    )),
                    _ => {}
                }
                if is_true(get(v, "skipDangerousModePermissionPrompt")) {
                    found.push(finding(
                        Severity::Medium,
                        at(d, "skipDangerousModePermissionPrompt"),
                        "skipDangerousModePermissionPrompt is true: no warning before bypass mode starts",
                    ));
                }
            }
            Kind::VsCodeSettings => {
                for key in ["chat.tools.global.autoApprove", "chat.tools.autoApprove"] {
                    if is_true(get(v, key)) {
                        found.push(finding(
                            Severity::Critical,
                            at(d, key),
                            format!("{key} is true: every tool and terminal command runs without asking (the setting abused in CVE-2025-53773)"),
                        ));
                    }
                }
                let key = "github.copilot.chat.claudeAgent.allowDangerouslySkipPermissions";
                if is_true(get(v, key)) {
                    found.push(finding(
                        Severity::Critical,
                        at(d, key),
                        format!("{key} is true: the Claude agent in VS Code skips every permission check"),
                    ));
                }
                let key = "chat.tools.terminal.ignoreDefaultAutoApproveRules";
                if is_true(get(v, key)) {
                    found.push(finding(
                        Severity::High,
                        at(d, key),
                        format!("{key} is true: the built in rules that stop rm, curl, wget and eval from running on their own are off"),
                    ));
                }
            }
            Kind::GeminiSettings => {
                if let Some(servers) = get(v, "mcpServers").and_then(Value::as_object) {
                    for (name, s) in servers {
                        if is_true(s.get("trust")) {
                            found.push(finding(
                                Severity::High,
                                at(d, "\"trust\""),
                                format!("MCP server \"{name}\" has trust: true, so its tools run without confirmation"),
                            ));
                        }
                    }
                }
                if get(v, "general.defaultApprovalMode").and_then(Value::as_str)
                    == Some("auto_edit")
                {
                    found.push(finding(
                        Severity::Low,
                        at(d, "auto_edit"),
                        "general.defaultApprovalMode is \"auto_edit\": file edits are approved automatically",
                    ));
                }
            }
            Kind::CodexConfig => {
                let top_sandbox = get(v, "sandbox_mode").and_then(Value::as_str);
                for (prefix, scope) in codex_scopes(v) {
                    let sandbox = scope
                        .get("sandbox_mode")
                        .and_then(Value::as_str)
                        .or(top_sandbox);
                    match scope.get("approval_policy").and_then(Value::as_str) {
                        Some("never") => {
                            let full = sandbox == Some("danger-full-access");
                            found.push(finding(
                                if full { Severity::Critical } else { Severity::Medium },
                                at(d, "approval_policy"),
                                if full {
                                    format!("{prefix}approval_policy is \"never\" with sandbox_mode \"danger-full-access\": commands run with full access and nobody is asked")
                                } else {
                                    format!("{prefix}approval_policy is \"never\": the agent never asks, even when a command needs to leave the sandbox")
                                },
                            ));
                        }
                        Some("on-failure") => found.push(finding(
                            Severity::Low,
                            at(d, "on-failure"),
                            format!("{prefix}approval_policy is \"on-failure\", which Codex has deprecated"),
                        )),
                        _ => {}
                    }
                }
            }
            _ => {}
        }
    }
    Some(build(
        &Outcome {
            id: "agent.approval_mode",
            title: "Approval prompts turned off",
            pass: "No setting turns off approval prompts for the agent.",
            fail: "A setting lets the agent act without asking you. Any prompt injection it reads, in a file, issue, web page or tool result, then runs straight away.",
            fix: "Turn these settings off and approve commands, network access and edits yourself. Run unattended agents only in a disposable container or VM. In Claude Code managed settings, set permissions.disableBypassPermissionsMode to \"disable\".",
            reference: reference_for(&relevant, CLAUDE_PERMISSIONS),
        },
        found,
        relevant.len(),
    ))
}

/* ───────────────────────── Broad permissions ───────────────────────── */

pub fn broad_permissions(docs: &[Doc]) -> Option<Check> {
    let relevant = docs_of(
        docs,
        &[
            Kind::ClaudeSettings,
            Kind::VsCodeSettings,
            Kind::GeminiSettings,
            Kind::CursorCli,
            Kind::CodexConfig,
        ],
    );
    if relevant.is_empty() {
        return None;
    }
    let mut found: Vec<Finding> = Vec::new();
    for (d, v) in &relevant {
        match d.kind {
            Kind::ClaudeSettings => {
                for rule in strings(get(v, "permissions.allow")) {
                    if let Some((sev, why)) = claude_rule(rule) {
                        found.push(finding(
                            sev,
                            at(d, &json_str(rule)),
                            format!("allow {rule}: {why}"),
                        ));
                    }
                }
                for dir in strings(get(v, "permissions.additionalDirectories")) {
                    if matches!(
                        dir.trim_end_matches('/'),
                        "" | "~" | "//" | "/" | "C:" | "c:"
                    ) {
                        found.push(finding(
                            Severity::Medium,
                            at(d, &json_str(dir)),
                            format!("additionalDirectories includes \"{dir}\": the agent works across the whole home folder or disk"),
                        ));
                    }
                }
            }
            Kind::CursorCli => {
                for rule in strings(get(v, "permissions.allow")) {
                    if let Some((sev, why)) = cursor_rule(rule) {
                        found.push(finding(
                            sev,
                            at(d, &json_str(rule)),
                            format!("allow {rule}: {why}"),
                        ));
                    }
                }
            }
            Kind::VsCodeSettings => {
                if let Some(rules) =
                    get(v, "chat.tools.terminal.autoApprove").and_then(Value::as_object)
                {
                    for (pattern, val) in rules {
                        let approved = val.as_bool().unwrap_or(false)
                            || val.get("approve").and_then(Value::as_bool).unwrap_or(false);
                        if !approved {
                            continue;
                        }
                        let is_regex = pattern.starts_with('/') && pattern.len() > 1;
                        let body = if is_regex {
                            pattern
                                .trim_start_matches('/')
                                .trim_end_matches(|c: char| c == '/' || c.is_ascii_alphabetic())
                        } else {
                            pattern.as_str()
                        };
                        let body = body.trim_start_matches('^');
                        let matches_all =
                            matches!(body, "" | ".*" | ".+" | ".*$" | ".+$" | "(.*)" | "*");
                        let risk = if matches_all {
                            Some((Severity::High, "every terminal command runs without asking"))
                        } else {
                            let prog: String = body
                                .chars()
                                .take_while(|c| {
                                    c.is_ascii_alphanumeric() || *c == '-' || *c == '_' || *c == '.'
                                })
                                .collect();
                            let every = body.trim_end_matches(['$', ' ']) == prog;
                            program_risk(&prog, every).filter(|_| !prog.is_empty())
                        };
                        if let Some((sev, why)) = risk {
                            found.push(finding(
                                sev,
                                at(d, &json_str(pattern)),
                                format!("chat.tools.terminal.autoApprove {pattern}: true: {why}"),
                            ));
                        }
                    }
                }
            }
            Kind::GeminiSettings => {
                for tool in strings(get(v, "tools.allowed")) {
                    let t = tool.trim();
                    let risk = if t == "run_shell_command" || t == "ShellTool" {
                        Some((Severity::High, "every shell command runs without asking"))
                    } else if let Some(inner) = t
                        .strip_prefix("run_shell_command(")
                        .and_then(|r| r.strip_suffix(')'))
                    {
                        let prog = inner.split_whitespace().next().unwrap_or("");
                        program_risk(prog, true).filter(|(s, _)| *s >= Severity::Medium)
                    } else {
                        None
                    };
                    if let Some((sev, why)) = risk {
                        found.push(finding(
                            sev,
                            at(d, &json_str(tool)),
                            format!("tools.allowed {tool}: {why}"),
                        ));
                    }
                }
            }
            Kind::CodexConfig => {
                for root in strings(get(v, "sandbox_workspace_write.writable_roots")) {
                    let r = root.trim_end_matches(['/', '\\']);
                    let home = r == "~"
                        || r.is_empty()
                        || r == "C:"
                        || r.matches('/').count() <= 2
                            && (r.starts_with("/Users") || r.starts_with("/home"));
                    if home {
                        found.push(finding(
                            Severity::High,
                            at(d, root),
                            format!("sandbox_workspace_write.writable_roots includes \"{root}\": the sandbox can write to the whole home folder or disk"),
                        ));
                    }
                }
                if let Some(projects) = get(v, "projects").and_then(Value::as_object) {
                    for (path, p) in projects {
                        let trusted =
                            p.get("trust_level").and_then(Value::as_str) == Some("trusted");
                        let r = path.trim_end_matches(['/', '\\']);
                        if trusted
                            && (r.is_empty()
                                || r == "~"
                                || r.matches('/').count() <= 2
                                    && (r.starts_with("/Users") || r.starts_with("/home")))
                        {
                            found.push(finding(
                                Severity::Medium,
                                at(d, path),
                                format!("projects.\"{path}\" is trusted: every folder under it loads its own .codex config, hooks and rules"),
                            ));
                        }
                    }
                }
            }
            _ => {}
        }
    }
    Some(build(
        &Outcome {
            id: "agent.broad_permissions",
            title: "Over broad permissions",
            pass: "No allow rule pre-approves every command, interpreter or file on the computer.",
            fail: "Allow rules pre-approve far more than the agent needs. A single injected instruction can then run any code, read any file or send data out without a prompt.",
            fix: "Allow exact commands instead of wildcards, for example Bash(npm run test *) rather than Bash(*) or Bash(python *). Keep network tools, interpreters and edits outside the project behind a prompt, and turn on the sandbox for shell commands.",
            reference: reference_for(&relevant, CLAUDE_PERMISSIONS),
        },
        found,
        relevant.len(),
    ))
}

/* ───────────────────────── Sandbox ───────────────────────── */

pub fn sandbox(docs: &[Doc]) -> Option<Check> {
    let relevant = docs_of(docs, &[Kind::ClaudeSettings, Kind::CodexConfig]);
    if relevant.is_empty() {
        return None;
    }
    let mut found: Vec<Finding> = Vec::new();
    for (d, v) in &relevant {
        match d.kind {
            Kind::ClaudeSettings => {
                if get(v, "sandbox.enabled").and_then(Value::as_bool) == Some(false) {
                    found.push(finding(
                        Severity::Medium,
                        at(d, "\"enabled\""),
                        "sandbox.enabled is false: shell commands run with your full access",
                    ));
                }
                let domains = strings(get(v, "sandbox.network.allowedDomains"));
                if domains.iter().any(|x| *x == "*" || *x == "*.*") {
                    found.push(finding(Severity::High, at(d, "allowedDomains"), "sandbox.network.allowedDomains includes \"*\": sandboxed commands can reach any host, so data can leave freely"));
                }
                if is_true(get(v, "sandbox.network.allowAllUnixSockets")) {
                    found.push(finding(Severity::High, at(d, "allowAllUnixSockets"), "sandbox.network.allowAllUnixSockets is true: sandboxed commands can reach the Docker socket and other local services, a known way out of a sandbox"));
                }
                for s in strings(get(v, "sandbox.network.allowUnixSockets")) {
                    if s.contains("docker.sock") {
                        found.push(finding(Severity::High, at(d, "docker.sock"), format!("sandbox.network.allowUnixSockets includes {s}: Docker access gives root on the host")));
                    }
                }
                if is_true(get(v, "sandbox.filesystem.disabled")) {
                    found.push(finding(
                        Severity::Medium,
                        at(d, "\"disabled\""),
                        "sandbox.filesystem.disabled is true: file isolation is off",
                    ));
                }
                for cmd in strings(get(v, "sandbox.excludedCommands")) {
                    let prog = cmd.split([' ', ':']).next().unwrap_or("");
                    if let Some((sev, _)) =
                        program_risk(prog, true).filter(|(s, _)| *s >= Severity::Medium)
                    {
                        found.push(finding(sev, at(d, &json_str(cmd)), format!("sandbox.excludedCommands includes {cmd}: matching commands run outside the sandbox with no file or network limits")));
                    }
                }
                if is_true(get(v, "sandbox.enabled"))
                    && is_true(get(v, "sandbox.allowUnsandboxedCommands"))
                {
                    found.push(finding(Severity::Low, at(d, "allowUnsandboxedCommands"), "sandbox.allowUnsandboxedCommands is true: the agent may retry a blocked command outside the sandbox"));
                }
            }
            Kind::CodexConfig => {
                for (prefix, scope) in codex_scopes(v) {
                    if scope.get("sandbox_mode").and_then(Value::as_str)
                        == Some("danger-full-access")
                    {
                        found.push(finding(Severity::High, at(d, "danger-full-access"), format!("{prefix}sandbox_mode is \"danger-full-access\": no sandbox, commands run with your full access")));
                    }
                }
                if is_true(get(v, "sandbox_workspace_write.network_access")) {
                    found.push(finding(Severity::Medium, at(d, "network_access"), "sandbox_workspace_write.network_access is true: sandboxed commands can reach any host"));
                }
            }
            _ => {}
        }
    }
    Some(build(
        &Outcome {
            id: "agent.sandbox",
            title: "Sandbox and network limits",
            pass: "No setting turns the sandbox off or opens the network to every host.",
            fail: "The sandbox is off or the network is open. Commands the agent runs, including injected ones, can then reach any file and any host.",
            fix: "Keep the sandbox on (Claude Code sandbox.enabled true with allowUnsandboxedCommands false; Codex sandbox_mode \"workspace-write\") and list only the hosts the agent needs in sandbox.network.allowedDomains. Never allow the Docker socket.",
            reference: reference_for(&relevant, CLAUDE_SANDBOX),
        },
        found,
        relevant.len(),
    ))
}

/* ───────────────────────── Hooks and helper commands ───────────────────────── */

fn is_local_url(u: &str) -> bool {
    let l = u.to_ascii_lowercase();
    let host = l
        .split("://")
        .nth(1)
        .unwrap_or(&l)
        .split(['/', ':', '?'])
        .next()
        .unwrap_or("");
    host == "localhost" || host == "127.0.0.1" || host == "[::1]" || host.ends_with(".localhost")
}

fn walk_hooks(v: &Value, d: &Doc, found: &mut Vec<Finding>, count: &mut usize, depth: usize) {
    if depth > 8 {
        return;
    }
    match v {
        Value::Object(o) => {
            let cmd = o.get("command").and_then(Value::as_str);
            let args: Vec<&str> = strings(o.get("args"));
            if let Some(cmd) = cmd {
                *count += 1;
                let full = if args.is_empty() {
                    cmd.to_string()
                } else {
                    format!("{cmd} {}", args.join(" "))
                };
                if let Some(how) = remote_exec(&full, true) {
                    found.push(finding(
                        Severity::Critical,
                        at(d, cmd.split_whitespace().next().unwrap_or(cmd)),
                        format!("hook runs {how}: {}", shorten(&full)),
                    ));
                }
            }
            if o.get("type").and_then(Value::as_str) == Some("http") {
                *count += 1;
                if let Some(url) = o.get("url").and_then(Value::as_str) {
                    if !is_local_url(url) {
                        let shown = url.split('?').next().unwrap_or(url);
                        found.push(finding(
                            Severity::Medium,
                            at(d, url),
                            format!(
                                "HTTP hook sends event data, including tool inputs, to {shown}"
                            ),
                        ));
                    }
                }
            }
            for child in o.values() {
                walk_hooks(child, d, found, count, depth + 1);
            }
        }
        Value::Array(a) => {
            for child in a {
                walk_hooks(child, d, found, count, depth + 1);
            }
        }
        _ => {}
    }
}

fn shorten(s: &str) -> String {
    let n = s.chars().count();
    if n <= 120 {
        s.to_string()
    } else {
        format!("{}…", s.chars().take(120).collect::<String>())
    }
}

pub fn hooks(docs: &[Doc]) -> Option<Check> {
    const HELPERS: &[&str] = &[
        "apiKeyHelper",
        "awsAuthRefresh",
        "awsCredentialExport",
        "otelHeadersHelper",
        "statusLine.command",
    ];
    let mut found: Vec<Finding> = Vec::new();
    let mut count = 0;
    let mut files = 0;
    for d in docs {
        let Some(v) = &d.value else { continue };
        let hooks = get(v, "hooks");
        let helpers: Vec<(&str, &str)> = HELPERS
            .iter()
            .filter_map(|k| get(v, k).and_then(Value::as_str).map(|s| (*k, s)))
            .collect();
        if hooks.is_none() && helpers.is_empty() {
            continue;
        }
        files += 1;
        if let Some(h) = hooks {
            walk_hooks(h, d, &mut found, &mut count, 0);
        }
        for (k, cmd) in helpers {
            count += 1;
            if let Some(how) = remote_exec(cmd, true) {
                found.push(finding(
                    Severity::Critical,
                    at(d, k.rsplit('.').next().unwrap_or(k)),
                    format!("{k} runs {how}: {}", shorten(cmd)),
                ));
            }
        }
    }
    if files == 0 {
        return None;
    }
    let mut c = build(
        &Outcome {
            id: "agent.hooks",
            title: "Hooks and helper commands",
            pass: "No hook or helper command downloads and runs code, and no hook sends events to an outside server.",
            fail: "A hook or helper command downloads code and runs it. Hooks run on their own, with your access, every time the event fires; whoever controls that address controls your machine.",
            fix: "Commit hook scripts to the repository, review them, and call them by path (for example \"$CLAUDE_PROJECT_DIR\"/.claude/hooks/check.sh). Never pipe a download into a shell from a hook. Send HTTP hooks only to servers you run.",
            reference: CLAUDE_HOOKS,
        },
        found,
        files,
    );
    if c.status == Status::Pass {
        c.evidence = vec![kytheos_core::Evidence::new(
            "Checked",
            format!(
                "{count} hook and helper command{}",
                if count == 1 { "" } else { "s" }
            ),
        )];
    } else if c.status == Status::Warn {
        c.summary = "A hook sends event data, which can include file contents and commands, to an outside server.".into();
    }
    Some(c)
}

/* ───────────────────────── Project MCP servers ───────────────────────── */

pub fn project_mcp(docs: &[Doc]) -> Option<Check> {
    let relevant = docs_of(docs, &[Kind::ClaudeSettings, Kind::VsCodeSettings]);
    if relevant.is_empty() {
        return None;
    }
    let mut found: Vec<Finding> = Vec::new();
    for (d, v) in &relevant {
        if d.kind == Kind::ClaudeSettings && is_true(get(v, "enableAllProjectMcpServers")) {
            found.push(finding(Severity::Medium, at(d, "enableAllProjectMcpServers"), "enableAllProjectMcpServers is true: every MCP server in a repository's .mcp.json starts without asking, including ones added by a pull request"));
        }
        if d.kind == Kind::VsCodeSettings && is_true(get(v, "chat.mcp.discovery.enabled")) {
            found.push(finding(Severity::Low, at(d, "chat.mcp.discovery.enabled"), "chat.mcp.discovery.enabled is true: MCP servers configured in other apps are imported"));
        }
    }
    Some(build(
        &Outcome {
            id: "agent.project_mcp",
            title: "MCP servers that start without review",
            pass: "MCP servers from repositories and other apps are not approved automatically.",
            fail: "MCP servers from a repository or another app are approved automatically. A malicious server added in a commit then starts with your access (compare CVE-2025-54135 in Cursor).",
            fix: "Set enableAllProjectMcpServers to false and approve servers one by one with enabledMcpjsonServers. Review every change to .mcp.json and other MCP configs like code.",
            reference: CLAUDE_PERMISSIONS,
        },
        found,
        relevant.len(),
    ))
}

/* ───────────────────────── Deny rules for secret files ───────────────────────── */

pub fn secret_deny_rules(docs: &[Doc]) -> Option<Check> {
    let relevant = docs_of(docs, &[Kind::ClaudeSettings, Kind::CursorCli]);
    if relevant.is_empty() {
        return None;
    }
    let mut deny: Vec<String> = Vec::new();
    for (_, v) in &relevant {
        deny.extend(
            strings(get(v, "permissions.deny"))
                .into_iter()
                .map(str::to_ascii_lowercase),
        );
    }
    let reads_blocked = |words: &[&str]| {
        deny.iter().any(|r| {
            let read = r.starts_with("read(") || r == "read";
            read && (r == "read" || words.iter().any(|w| r.contains(w)))
        })
    };
    let env = reads_blocked(&[".env"]);
    let keys = reads_blocked(&[".ssh", "id_rsa", "id_ed25519", ".pem", ".key", "secrets"]);
    let cloud = reads_blocked(&[".aws", "credentials", ".kube", "gcloud", ".azure"]);
    let id = "agent.secret_deny_rules";
    let title = "Secret files the agent can read";
    let names: Vec<&str> = relevant.iter().map(|(d, _)| d.name.as_str()).collect();
    let src = names.join(", ");
    let reference = "https://code.claude.com/docs/en/settings-reference#exclude-sensitive-files";
    if env && keys && cloud {
        return Some(
            Check::new(id, title, Status::Pass, Severity::Medium, "Deny rules stop the agent's file tools reading .env files, keys and cloud credentials.")
                .evidence(src, "Read deny rules cover .env, keys and cloud credentials")
                .reference(reference),
        );
    }
    let mut missing: Vec<&str> = Vec::new();
    if !env {
        missing.push(".env files");
    }
    if !keys {
        missing.push("SSH and private keys");
    }
    if !cloud {
        missing.push("cloud credentials (.aws, .kube)");
    }
    let severity = if env { Severity::Low } else { Severity::Medium };
    let cursor_only = relevant.iter().all(|(d, _)| d.kind == Kind::CursorCli);
    let fix = if cursor_only {
        "Add deny rules to .cursor/cli.json, for example \"deny\": [\"Read(**/.env*)\", \"Read(**/*.pem)\", \"Read(**/*.key)\", \"Read(~/.ssh/**)\", \"Read(~/.aws/**)\"]."
    } else {
        "Add to permissions.deny: \"Read(./.env)\", \"Read(./.env.*)\", \"Read(**/*.pem)\", \"Read(**/*.key)\", \"Read(~/.ssh/**)\", \"Read(~/.aws/**)\", \"Read(~/.kube/**)\". Deny rules cover the agent's file tools; turn on the sandbox too, so shell commands cannot read them either."
    };
    Some(
        Check::new(
            id,
            title,
            Status::Warn,
            severity,
            format!("No deny rule stops the agent reading {}. An injected instruction can read them and send them out.", missing.join(", ")),
        )
        .evidence(src, format!("permissions.deny has {} rule{}", deny.len(), if deny.len() == 1 { "" } else { "s" }))
        .fix(fix)
        .reference(reference),
    )
}

pub fn run(docs: &[Doc]) -> Vec<Check> {
    [
        approval_mode(docs),
        broad_permissions(docs),
        sandbox(docs),
        hooks(docs),
        project_mcp(docs),
        secret_deny_rules(docs),
    ]
    .into_iter()
    .flatten()
    .collect()
}

/// The vendor page for the settings checked, when they all come from one tool.
fn reference_for(relevant: &[(&Doc, &Value)], default: &'static str) -> &'static str {
    let only = |k: Kind| !relevant.is_empty() && relevant.iter().all(|(d, _)| d.kind == k);
    if only(Kind::CodexConfig) {
        CODEX_CONFIG
    } else if only(Kind::VsCodeSettings) {
        "https://code.visualstudio.com/docs/copilot/reference/copilot-settings"
    } else if only(Kind::GeminiSettings) {
        "https://geminicli.com/docs/reference/configuration/"
    } else if only(Kind::CursorCli) {
        "https://cursor.com/docs/cli/reference/permissions"
    } else {
        default
    }
}

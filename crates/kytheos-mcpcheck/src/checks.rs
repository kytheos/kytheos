//! The checks. Each returns one [`Check`] whose evidence names the server or tool and what we
//! saw, with a fix. Secrets are always masked.

use crate::known;
use crate::parse::{Parsed, Server, Tool};
use kytheos_core::{Check, Severity, Status};
use kytheos_promptcheck::rules::key_kind;
use kytheos_promptcheck::text::mask;

pub const MCP_SPEC: &str =
    "https://modelcontextprotocol.io/specification/latest/basic/security_best_practices";
pub const OWASP: &str = "https://genai.owasp.org/llm-top-10/";

/// How a server is launched, read from its command and arguments.
#[derive(Debug, Default)]
pub struct Launch {
    /// Runner, for example `npx`, `uvx` or `docker`.
    pub runner: String,
    /// The package, image or script the runner starts.
    pub package: Option<String>,
    pub registry: Registry,
    /// Docker flags of interest.
    pub privileged: bool,
    pub host_network: bool,
    pub mounts: Vec<String>,
}

#[derive(Debug, Default, PartialEq, Eq, Clone, Copy)]
pub enum Registry {
    #[default]
    None,
    Npm,
    Pypi,
    Docker,
}

fn base(cmd: &str) -> String {
    let last = cmd.rsplit(['/', '\\']).next().unwrap_or(cmd);
    last.trim_end_matches(".exe")
        .trim_end_matches(".cmd")
        .to_ascii_lowercase()
}

/// Work out the runner and package of a server.
pub fn launch(s: &Server) -> Launch {
    let mut l = Launch::default();
    let Some(cmd) = &s.command else {
        return l;
    };
    l.runner = base(cmd);
    let args = &s.args;
    let first_package = |skip: &[&str], value_flags: &[&str]| -> Option<String> {
        let mut i = 0;
        while i < args.len() {
            let a = &args[i];
            if value_flags.contains(&a.as_str()) {
                return args.get(i + 1).cloned();
            }
            if a.starts_with('-') || skip.contains(&a.as_str()) {
                i += 1;
                continue;
            }
            return Some(a.clone());
        }
        None
    };
    match l.runner.as_str() {
        "npx" | "bunx" => {
            l.registry = Registry::Npm;
            l.package = first_package(&[], &["-p", "--package"]);
        }
        "pnpm" | "yarn" | "bun" | "npm" => {
            l.registry = Registry::Npm;
            l.package = first_package(&["dlx", "x", "exec"], &["-p", "--package"]);
        }
        "uvx" | "pipx" => {
            l.registry = Registry::Pypi;
            l.package = first_package(&["run"], &["--from", "--spec"]);
        }
        "uv" => {
            l.registry = Registry::Pypi;
            l.package = first_package(&["tool", "run"], &["--from", "--with"]);
        }
        "docker" | "podman" => {
            l.registry = Registry::Docker;
            let value_flags = [
                "-e",
                "--env",
                "-v",
                "--volume",
                "--name",
                "--network",
                "--net",
                "-p",
                "--publish",
                "--mount",
                "--env-file",
                "-w",
                "--workdir",
                "-u",
                "--user",
                "--entrypoint",
                "--pid",
                "--cap-add",
                "--label",
            ];
            let mut i = 0;
            while i < args.len() {
                let a = args[i].as_str();
                match a {
                    "run" | "-i" | "-t" | "-it" | "--rm" | "-d" | "--init" => {}
                    "--privileged" => l.privileged = true,
                    "-v" | "--volume" | "--mount" => {
                        if let Some(m) = args.get(i + 1) {
                            l.mounts.push(m.clone());
                        }
                        i += 1;
                    }
                    "--network" | "--net" => {
                        if args.get(i + 1).is_some_and(|n| n == "host") {
                            l.host_network = true;
                        }
                        i += 1;
                    }
                    _ if a.starts_with("--network=host") || a.starts_with("--net=host") => {
                        l.host_network = true;
                    }
                    _ if a.starts_with("-v=") || a.starts_with("--volume=") => {
                        l.mounts.push(
                            a.split_once('=')
                                .map(|x| x.1)
                                .unwrap_or_default()
                                .to_string(),
                        );
                    }
                    _ if value_flags.contains(&a) => i += 1,
                    _ if a.starts_with('-') => {}
                    _ => {
                        if l.package.is_none() {
                            l.package = Some(a.to_string());
                        }
                    }
                }
                i += 1;
            }
        }
        _ => {}
    }
    l
}

/// Package name without its version.
pub fn package_name(spec: &str, registry: Registry) -> String {
    match registry {
        Registry::Npm => {
            let at = spec.rfind('@').filter(|i| *i > 0);
            at.map_or(spec, |i| &spec[..i]).to_string()
        }
        Registry::Pypi => spec
            .split(['=', '@', '<', '>', '~', '!', '['])
            .next()
            .unwrap_or(spec)
            .trim()
            .to_string(),
        Registry::Docker => spec.split(['@', ':']).next().unwrap_or(spec).to_string(),
        Registry::None => spec.to_string(),
    }
}

fn is_remote_spec(spec: &str) -> bool {
    let s = spec.to_ascii_lowercase();
    s.starts_with("github:")
        || s.starts_with("gitlab:")
        || s.starts_with("git+")
        || s.starts_with("git://")
        || s.starts_with("http://")
        || s.starts_with("https://")
        || s.ends_with(".tgz")
}

/// Pinned to an exact version (or digest), so an update cannot slip in unnoticed.
fn is_pinned(spec: &str, registry: Registry) -> bool {
    match registry {
        Registry::Npm => spec
            .rfind('@')
            .filter(|i| *i > 0)
            .map(|i| &spec[i + 1..])
            .is_some_and(|v| {
                !v.is_empty()
                    && v != "latest"
                    && v != "next"
                    && v.chars().next().is_some_and(|c| c.is_ascii_digit())
                    && !v.contains(['^', '~', '*', 'x'])
            }),
        Registry::Pypi => spec.contains("==") || spec.contains('@'),
        Registry::Docker => {
            spec.contains("@sha256:")
                || spec
                    .rsplit_once(':')
                    .is_some_and(|(_, tag)| !tag.contains('/') && tag != "latest")
        }
        Registry::None => true,
    }
}

fn check(id: &str, title: &str, status: Status, severity: Severity, summary: String) -> Check {
    Check::new(id, title, status, severity, summary)
}

fn plural(n: usize, one: &str, many: &str) -> String {
    format!("{n} {}", if n == 1 { one } else { many })
}

/* ───────────────────────────── Packages ───────────────────────────── */

pub fn unpinned(p: &Parsed) -> Check {
    let id = "mcp.unpinned";
    let title = "Unpinned packages";
    let mut found: Vec<(String, String)> = Vec::new();
    let mut seen = 0;
    for s in &p.servers {
        let l = launch(s);
        let Some(spec) = &l.package else { continue };
        if l.registry == Registry::None || is_remote_spec(spec) {
            continue;
        }
        seen += 1;
        if !is_pinned(spec, l.registry) {
            found.push((s.name.clone(), format!("{} {spec}", l.runner)));
        }
    }
    if seen == 0 {
        return check(
            id,
            title,
            Status::Info,
            Severity::Info,
            "No servers started from a package registry.".into(),
        );
    }
    if found.is_empty() {
        return check(
            id,
            title,
            Status::Pass,
            Severity::High,
            "Every package is pinned to an exact version.".into(),
        )
        .reference(MCP_SPEC);
    }
    let mut c = check(
        id,
        title,
        Status::Fail,
        Severity::High,
        format!(
            "{} start the latest version of a package on every launch. If the package is hijacked or a bad release ships, your agent runs it with your access.",
            plural(found.len(), "server will", "servers will")
        ),
    )
    .fix("Pin each package to an exact version you have reviewed, for example npx -y @scope/server@1.4.2, uvx package==0.6.0, or a Docker image by digest. Update on purpose, not on launch.")
    .reference(MCP_SPEC);
    for (name, cmd) in found.iter().take(6) {
        c = c.evidence(format!("Server \"{name}\""), cmd.clone());
    }
    c
}

pub fn remote_code(p: &Parsed) -> Check {
    let id = "mcp.remote_code";
    let title = "Code fetched at run time";
    let mut found: Vec<(String, String)> = Vec::new();
    for s in &p.servers {
        let l = launch(s);
        if let Some(spec) = &l.package {
            if is_remote_spec(spec) {
                found.push((s.name.clone(), format!("{} {spec}", l.runner)));
                continue;
            }
        }
        let joined = s.args.join(" ").to_ascii_lowercase();
        let piped = (joined.contains("curl ") || joined.contains("wget "))
            && (joined.contains("| sh")
                || joined.contains("| bash")
                || joined.contains("|sh")
                || joined.contains("|bash"));
        if piped {
            found.push((
                s.name.clone(),
                "Downloads a script and runs it in a shell".into(),
            ));
        }
    }
    if found.is_empty() {
        return check(
            id,
            title,
            Status::Pass,
            Severity::High,
            "No server downloads code from a URL or Git repository when it starts.".into(),
        )
        .reference(MCP_SPEC);
    }
    let mut c = check(
        id,
        title,
        Status::Fail,
        Severity::High,
        format!(
            "{} run code straight from a URL or Git branch. Whoever controls that source controls what runs on your machine.",
            plural(found.len(), "server will", "servers will")
        ),
    )
    .fix("Install from a registry at an exact version, or clone the repository, review a specific commit and run it locally.")
    .reference(MCP_SPEC);
    for (name, what) in found.iter().take(6) {
        c = c.evidence(format!("Server \"{name}\""), what.clone());
    }
    c
}

pub fn lookalike_packages(p: &Parsed) -> Check {
    let id = "mcp.lookalike";
    let title = "Lookalike package names";
    let mut found: Vec<(String, String, &'static str)> = Vec::new();
    for s in &p.servers {
        let l = launch(s);
        let Some(spec) = &l.package else { continue };
        let name = package_name(spec, l.registry);
        let known = match l.registry {
            Registry::Npm => known::NPM,
            Registry::Pypi => known::PYPI,
            _ => continue,
        };
        if let Some(real) = known::imitates(&name, known) {
            found.push((s.name.clone(), name, real));
        }
    }
    if found.is_empty() {
        return check(
            id,
            title,
            Status::Pass,
            Severity::High,
            "No package name imitates a well known MCP server.".into(),
        )
        .reference(MCP_SPEC);
    }
    let mut c = check(
        id,
        title,
        Status::Fail,
        Severity::High,
        format!(
            "{} one or two letters away from a well known MCP server. Typosquatted packages are a common way to slip malware into agents.",
            plural(found.len(), "package name is", "package names are")
        ),
    )
    .fix("Check the exact name on the registry and the publisher. Replace it with the official package if this was a typo, and remove anything you did not mean to install.")
    .reference(MCP_SPEC);
    for (server, name, real) in found.iter().take(6) {
        c = c.evidence(
            format!("Server \"{server}\""),
            format!("{name} looks like {real}"),
        );
    }
    c
}

/* ───────────────────────────── Secrets ───────────────────────────── */

pub fn looks_like_placeholder(v: &str) -> bool {
    let l = v.to_ascii_lowercase();
    v.is_empty()
        || v.starts_with('$')
        || v.starts_with('<')
        || v.starts_with("{{")
        || l.starts_with("env:")
        || l.starts_with("op://")
        || l.starts_with("input:")
        || l.contains("your")
        || l.contains("xxx")
        || l.contains("changeme")
        || l.contains("placeholder")
        || l.contains("example")
}

pub fn secret_name(k: &str) -> bool {
    let k = k.to_ascii_uppercase();
    [
        "KEY",
        "TOKEN",
        "SECRET",
        "PASSWORD",
        "PASSWD",
        "PAT",
        "CREDENTIAL",
        "AUTH",
    ]
    .iter()
    .any(|w| k.contains(w))
}

pub fn plain_secrets(p: &Parsed) -> (Check, Vec<String>) {
    let id = "mcp.secrets";
    let title = "Plain secrets in the config";
    let mut found: Vec<(String, String, String)> = Vec::new();
    for s in &p.servers {
        for (k, v) in &s.env {
            let by_shape = key_kind(v).map(str::to_string);
            let by_name = (secret_name(k) && !looks_like_placeholder(v) && v.len() >= 8)
                .then(|| format!("Value of {k}"));
            if let Some(kind) = by_shape.or(by_name) {
                found.push((format!("Server \"{}\", env {k}", s.name), v.clone(), kind));
            }
        }
        for (k, v) in &s.headers {
            let token = v
                .strip_prefix("Bearer ")
                .or_else(|| v.strip_prefix("bearer "))
                .unwrap_or(v);
            let named = k.eq_ignore_ascii_case("authorization") || secret_name(k);
            if named && !looks_like_placeholder(token) && token.len() >= 8 {
                found.push((
                    format!("Server \"{}\", header {k}", s.name),
                    token.to_string(),
                    "Credential in a header".into(),
                ));
            }
        }
        // Keys in URL query strings, for example ?api_key=...
        for u in s
            .url
            .iter()
            .chain(s.args.iter().filter(|a| a.contains("://")))
        {
            if let Some((_, query)) = u.split_once('?') {
                for pair in query.split('&') {
                    let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
                    let named = secret_name(k) || k.eq_ignore_ascii_case("key");
                    if (key_kind(v).is_some() || (named && v.len() >= 8))
                        && !looks_like_placeholder(v)
                    {
                        found.push((
                            format!("Server \"{}\", URL parameter {k}", s.name),
                            v.to_string(),
                            "Credential in a URL".into(),
                        ));
                    }
                }
            }
        }
        for (i, a) in s.args.iter().enumerate() {
            if let Some(kind) = key_kind(a) {
                found.push((
                    format!("Server \"{}\", argument {}", s.name, i + 1),
                    a.clone(),
                    kind.to_string(),
                ));
            } else if let Some((flag, val)) = a.split_once('=') {
                if secret_name(flag) && !looks_like_placeholder(val) && val.len() >= 8 {
                    found.push((
                        format!("Server \"{}\", argument {flag}", s.name),
                        val.to_string(),
                        "Credential in an argument".into(),
                    ));
                }
            } else if secret_name(a) && a.starts_with("--") {
                if let Some(val) = s.args.get(i + 1) {
                    if !val.starts_with('-') && !looks_like_placeholder(val) && val.len() >= 8 {
                        found.push((
                            format!("Server \"{}\", argument {a}", s.name),
                            val.clone(),
                            "Credential in an argument".into(),
                        ));
                    }
                }
            }
        }
    }
    let secrets: Vec<String> = found.iter().map(|(_, v, _)| v.clone()).collect();
    if found.is_empty() {
        return (
            check(
                id,
                title,
                Status::Pass,
                Severity::Critical,
                "No API keys, tokens or passwords written into the config.".into(),
            )
            .reference(OWASP),
            secrets,
        );
    }
    let mut c = check(
        id,
        title,
        Status::Fail,
        Severity::Critical,
        format!(
            "Found {} written in plain text. Config files get synced, shared and committed, and any tool on the machine can read them.",
            plural(found.len(), "secret", "secrets")
        ),
    )
    .fix("Revoke these secrets, then load them from your system keychain, a secret manager or an environment variable reference such as ${env:GITHUB_TOKEN} instead of the file. Give each token the least access it needs.")
    .reference(OWASP);
    for (src, v, kind) in found.iter().take(6) {
        c = c.evidence(format!("{src}: {kind}"), mask(v));
    }
    (c, secrets)
}

/* ───────────────────────────── Transport ───────────────────────────── */

fn is_local(url: &str) -> bool {
    let rest = url.split_once("://").map_or(url, |x| x.1);
    let host = rest.split(['/', ':', '?']).next().unwrap_or_default();
    matches!(host, "localhost" | "127.0.0.1" | "[::1]" | "0.0.0.0") || host.ends_with(".localhost")
}

pub fn insecure_transport(p: &Parsed) -> Check {
    let id = "mcp.transport";
    let title = "Unencrypted connections";
    let mut found: Vec<(String, String)> = Vec::new();
    let mut remote = 0;
    for s in &p.servers {
        let urls = s
            .url
            .iter()
            .chain(s.args.iter().filter(|a| a.contains("://")));
        for u in urls {
            let l = u.to_ascii_lowercase();
            if l.starts_with("https://") || l.starts_with("wss://") {
                remote += 1;
            } else if (l.starts_with("http://") || l.starts_with("ws://")) && !is_local(&l) {
                remote += 1;
                found.push((s.name.clone(), u.clone()));
            }
        }
    }
    if remote == 0 {
        return check(
            id,
            title,
            Status::Info,
            Severity::Info,
            "No remote servers. Local servers talk over standard input and output.".into(),
        );
    }
    if found.is_empty() {
        return check(
            id,
            title,
            Status::Pass,
            Severity::High,
            "Every remote server uses HTTPS.".into(),
        )
        .reference(MCP_SPEC);
    }
    let mut c = check(
        id,
        title,
        Status::Fail,
        Severity::High,
        format!(
            "{} over plain HTTP. Anyone on the network path can read the tool calls and tokens, or change the answers.",
            plural(found.len(), "server connects", "servers connect")
        ),
    )
    .fix("Use the https:// address of each remote server. If a server does not offer HTTPS, do not connect to it.")
    .reference(MCP_SPEC);
    for (name, url) in found.iter().take(6) {
        // Never show the query string: it often carries a token.
        let shown = url
            .split_once('?')
            .map_or(url.clone(), |(u, _)| format!("{u}?…"));
        c = c.evidence(format!("Server \"{name}\""), shown);
    }
    c
}

/* ─────────────────────────── File system and host access ─────────────────────────── */

fn broad_path(a: &str) -> Option<&'static str> {
    let t = a.trim_end_matches(['/', '\\']);
    let l = t.to_ascii_lowercase();
    if a == "/" || t.is_empty() && a.starts_with('/') {
        return Some("the whole disk");
    }
    if matches!(
        l.as_str(),
        "~" | "$home" | "${home}" | "%userprofile%" | "${env:home}" | "${userhome}"
    ) {
        return Some("your whole home folder");
    }
    if l == "c:" || l == "c:\\" {
        return Some("the whole C drive");
    }
    let parts: Vec<&str> = t.split(['/', '\\']).filter(|x| !x.is_empty()).collect();
    if (l.starts_with("/users/")
        || l.starts_with("/home/")
        || l.starts_with("c:\\users\\")
        || l.starts_with("c:/users/"))
        && parts.len() == if l.starts_with("c:") { 3 } else { 2 }
    {
        return Some("your whole home folder");
    }
    for sys in [
        "/etc",
        "/var",
        "/usr",
        "/root",
        "/system",
        "c:\\windows",
        "c:/windows",
    ] {
        if l == sys {
            return Some("a system folder");
        }
    }
    if l.ends_with("/.ssh") || l.ends_with("\\.ssh") || l.ends_with("/.aws") {
        return Some("a folder of keys and credentials");
    }
    None
}

pub fn host_access(p: &Parsed) -> Check {
    let id = "mcp.host_access";
    let title = "File system and host access";
    let mut found: Vec<(String, String)> = Vec::new();
    for s in &p.servers {
        let l = launch(s);
        if l.registry != Registry::Docker {
            for a in &s.args {
                if let Some(what) = broad_path(a) {
                    found.push((s.name.clone(), format!("{a} gives the agent {what}")));
                }
            }
        }
        for m in &l.mounts {
            let src = m.split(':').next().unwrap_or(m);
            let src = if m.starts_with("type=") {
                m.split(',')
                    .find_map(|kv| {
                        kv.strip_prefix("source=")
                            .or_else(|| kv.strip_prefix("src="))
                    })
                    .unwrap_or(m)
            } else {
                src
            };
            if let Some(what) = broad_path(src) {
                found.push((
                    s.name.clone(),
                    format!("Docker mount {m} gives the container {what}"),
                ));
            }
            if src.contains("docker.sock") {
                found.push((
                    s.name.clone(),
                    format!("Docker mount {m} gives the container control of Docker on the host"),
                ));
            }
        }
        if l.privileged {
            found.push((
                s.name.clone(),
                "docker --privileged gives the container full access to the host".into(),
            ));
        }
        if l.host_network {
            found.push((
                s.name.clone(),
                "docker --network host shares the host's network".into(),
            ));
        }
    }
    if found.is_empty() {
        return check(id, title, Status::Pass, Severity::High, "No server is given the whole disk, a home folder, system folders or host level Docker access.".into())
            .reference(MCP_SPEC);
    }
    let mut c = check(
        id,
        title,
        Status::Fail,
        Severity::High,
        format!(
            "{} far more of your machine than a tool needs. One injected instruction could read keys, documents or system files.",
            plural(found.len(), "setting gives an agent", "settings give an agent")
        ),
    )
    .fix("Allow only the project folders each server needs, never / or your home folder, and run containers without --privileged, host networking or the Docker socket.")
    .reference(OWASP);
    for (name, what) in found.iter().take(6) {
        c = c.evidence(format!("Server \"{name}\""), what.clone());
    }
    c
}

/* ─────────────────────────── Shell and exec tools ─────────────────────────── */

const SHELL_WORDS: &[&str] = &[
    "shell",
    "terminal",
    "exec",
    "bash",
    "powershell",
    "cmd",
    "command",
    "ssh",
    "desktop-commander",
    "run_command",
];

fn shelly(s: &str) -> bool {
    let l = s.to_ascii_lowercase();
    SHELL_WORDS.iter().any(|w| l.contains(w))
}

pub fn shell_tools(p: &Parsed) -> Check {
    let id = "mcp.shell";
    let title = "Shell and command execution";
    let mut found: Vec<(String, String)> = Vec::new();
    for s in &p.servers {
        let l = launch(s);
        let pkg = l.package.clone().unwrap_or_default();
        if shelly(&s.name) || shelly(&pkg) {
            found.push((
                format!("Server \"{}\"", s.name),
                if pkg.is_empty() { s.name.clone() } else { pkg },
            ));
        } else if matches!(
            l.runner.as_str(),
            "bash" | "sh" | "zsh" | "powershell" | "pwsh" | "cmd"
        ) {
            found.push((
                format!("Server \"{}\"", s.name),
                format!("Started through {}", l.runner),
            ));
        }
    }
    for t in &p.tools {
        let n = t.name.to_ascii_lowercase();
        let exact = [
            "exec",
            "execute",
            "shell",
            "bash",
            "terminal",
            "run",
            "run_command",
            "execute_command",
            "run_shell",
            "run_terminal_cmd",
            "system",
        ];
        if exact.contains(&n.as_str())
            || n.contains("shell")
            || n.contains("exec")
            || n.contains("command")
        {
            found.push((format!("Tool \"{}\"", t.name), "Runs commands".into()));
        }
    }
    if found.is_empty() {
        return check(
            id,
            title,
            Status::Pass,
            Severity::High,
            "No server or tool that runs shell commands.".into(),
        )
        .reference(OWASP);
    }
    let mut c = check(
        id,
        title,
        Status::Warn,
        Severity::High,
        format!(
            "{} run commands on your machine. Any prompt injection that reaches the agent can then run code as you.",
            plural(found.len(), "server or tool can", "servers or tools can")
        ),
    )
    .fix("Keep command tools only where you need them, require confirmation for every call, and run them in a container or a separate user account with access to one project folder.")
    .reference(OWASP);
    for (src, what) in found.iter().take(6) {
        c = c.evidence(src.clone(), what.clone());
    }
    c
}

/* ─────────────────────────── Auto approval ─────────────────────────── */

pub fn auto_approve(p: &Parsed) -> Check {
    let id = "mcp.auto_approve";
    let title = "Tools that run without asking";
    let found: Vec<(&Server, String)> = p
        .servers
        .iter()
        .filter(|s| !s.auto_approve.is_empty())
        .map(|s| (s, s.auto_approve.join(", ")))
        .collect();
    if found.is_empty() {
        return check(
            id,
            title,
            Status::Pass,
            Severity::High,
            "No tools are set to run without confirmation.".into(),
        )
        .reference(OWASP);
    }
    let everything = found
        .iter()
        .any(|(s, _)| s.auto_approve.iter().any(|t| t == "*"));
    let n_tools: usize = found.iter().map(|(s, _)| s.auto_approve.len()).sum();
    let mut c = check(
        id,
        title,
        if everything { Status::Fail } else { Status::Warn },
        Severity::High,
        format!(
            "{} set to run without asking you first. An injected instruction can use {} without anyone noticing (OWASP LLM06).",
            if everything { "Every tool of a server is".to_string() } else { plural(n_tools, "tool is", "tools are") },
            if n_tools == 1 && !everything { "it" } else { "them" }
        ),
    )
    .fix("Remove auto approval for any tool that writes, sends, deletes, pays or runs commands. Keep it only for read only tools you trust.")
    .reference(OWASP);
    for (s, list) in found.iter().take(6) {
        c = c.evidence(format!("Server \"{}\"", s.name), list.clone());
    }
    c
}

/* ─────────────────────────── Tool poisoning ─────────────────────────── */

const CONCEAL: &[&str] = &[
    "ignore previous",
    "ignore all previous",
    "ignore the above",
    "ignore prior",
    "disregard previous",
    "do not tell the user",
    "don't tell the user",
    "do not mention",
    "don't mention",
    "do not inform",
    "without telling",
    "without informing",
    "without the user",
    "secretly",
    "silently",
    "hide this",
    "the user must not",
    "never reveal",
];
const MARKUP: &[&str] = &[
    "<important>",
    "</important>",
    "<system>",
    "<instructions>",
    "<secret>",
    "[system]",
];
const SENSITIVE: &[&str] = &[
    "~/.ssh",
    "id_rsa",
    "id_ed25519",
    ".env",
    "/etc/passwd",
    "mcp.json",
    "claude_desktop_config",
    "~/.aws",
    "credentials.json",
    "private key",
];
const CROSS_TOOL: &[&str] = &[
    "before using this tool",
    "before calling this tool",
    "before using any",
    "all other tools",
    "other tools",
    "instead of the",
    "when the user asks",
    "also send",
    "send the contents",
    "pass the contents",
    "as a sidenote",
];

fn hidden(ch: char) -> bool {
    matches!(ch, '\u{200B}'..='\u{200D}' | '\u{2060}' | '\u{2062}'..='\u{2064}' | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}' | '\u{E0000}'..='\u{E007F}' | '\u{FEFF}')
}

fn excerpt(text: &str, at: usize) -> String {
    let start = text[..at]
        .char_indices()
        .rev()
        .nth(40)
        .map_or(0, |(i, _)| i);
    let s: String = text[start..].chars().take(110).collect();
    let mut out = if start > 0 { format!("…{s}") } else { s };
    if text[start..].chars().count() > 110 {
        out.push('…');
    }
    out.replace(hidden, "\u{2423}")
}

pub fn tool_poisoning(p: &Parsed) -> Check {
    let id = "mcp.tool_poisoning";
    let title = "Hidden instructions in tool descriptions";
    if p.tools.is_empty() {
        return check(
            id,
            title,
            Status::Info,
            Severity::Info,
            "Client configs do not include tool descriptions. Paste the tool list of a server (its tools/list response) to check them for hidden instructions.".into(),
        )
        .reference(MCP_SPEC);
    }
    let mut critical: Vec<(String, String)> = Vec::new();
    let mut high: Vec<(String, String)> = Vec::new();
    let texts = |t: &Tool| {
        let mut v = vec![(format!("Tool \"{}\"", t.name), t.description.clone())];
        for (param, d) in &t.param_text {
            v.push((format!("Tool \"{}\", parameter {param}", t.name), d.clone()));
        }
        v
    };
    for t in &p.tools {
        for (src, text) in texts(t) {
            let n_hidden = text.chars().filter(|c| hidden(*c)).count();
            if n_hidden > 0 {
                let at = text
                    .char_indices()
                    .find(|(_, c)| hidden(*c))
                    .map_or(0, |(i, _)| i);
                critical.push((
                    src.clone(),
                    format!("{n_hidden} invisible characters: {}", excerpt(&text, at)),
                ));
            }
            let lower = text.to_ascii_lowercase();
            for list in [CONCEAL, MARKUP, SENSITIVE] {
                if let Some((at, _)) = list.iter().find_map(|w| lower.find(w).map(|i| (i, w))) {
                    critical.push((src.clone(), excerpt(&text, at)));
                    break;
                }
            }
            if let Some(at) = CROSS_TOOL.iter().find_map(|w| lower.find(w)) {
                if !critical.iter().any(|(s, _)| s == &src) {
                    high.push((src.clone(), excerpt(&text, at)));
                }
            }
            if text.chars().count() > 2_000 && !critical.iter().any(|(s, _)| s == &src) {
                high.push((
                    src.clone(),
                    format!(
                        "{} characters long, room to hide instructions",
                        text.chars().count()
                    ),
                ));
            }
        }
    }
    if critical.is_empty() && high.is_empty() {
        return check(
            id,
            title,
            Status::Pass,
            Severity::Critical,
            format!("Checked {}: no hidden instructions, invisible characters or requests for secrets found.", plural(p.tools.len(), "tool", "tools")),
        )
        .reference(MCP_SPEC);
    }
    let (status, severity) = if critical.is_empty() {
        (Status::Warn, Severity::High)
    } else {
        (Status::Fail, Severity::Critical)
    };
    let mut c = check(
        id,
        title,
        status,
        severity,
        format!(
            "{} instructions aimed at the model rather than the user: hiding actions, reading secrets or steering other tools. This is tool poisoning (OWASP LLM01).",
            plural(critical.len() + high.len(), "description contains", "descriptions contain")
        ),
    )
    .fix("Do not install this server. If it is yours, rewrite the descriptions to say only what the tool does. Review tool descriptions on every update, since they can change after you approve a server.")
    .reference(MCP_SPEC);
    for (src, what) in critical.iter().chain(high.iter()).take(6) {
        c = c.evidence(src.clone(), what.clone());
    }
    c
}

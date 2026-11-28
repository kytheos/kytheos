//! `kytheos`: run Kytheos checks from a terminal.
//!
//! ```text
//! kytheos domain-check example.com
//! kytheos domain-check example.com --json
//! kytheos lookalike example.com
//! kytheos guardian link "https://bit.ly/abc"
//! kytheos guardian message sms.txt        (or - to read standard input)
//! kytheos prompt-check system-prompt.txt  (or - to read standard input)
//! kytheos mcp-check claude_desktop_config.json
//! kytheos prompt-check system-prompt.txt --sarif > kytheos.sarif
//! kytheos prompt-check system-prompt.txt --fail-on high   (exit code 1 when a finding is high or worse)
//! kytheos mcp                             (MCP server on stdio, for AI assistants)
//! kytheos agent-check                     (the agent files in this folder)
//! kytheos agent-check AGENTS.md .claude/settings.json --json
//! kytheos email-header-check headers.txt  (or - to read standard input)
//! kytheos jwt-check -                     (token on standard input, kept out of shell history)
//! kytheos headers-check example.com       (security headers and cookies of one public page)
//! kytheos login                           (sign in to your Kytheos organisation in the browser)
//! kytheos whoami                          (organisation, plan and scopes of the sign in)
//! kytheos credits                         (credit balance, plan and recent use)
//! kytheos secrets-check ./repo            (paid: zipped here respecting .gitignore, then scanned)
//! kytheos dependency-check package-lock.json --fail-on high --yes
//! kytheos config-check infra/ --json
//! kytheos logout
//! ```
//!
//! Signed in (`kytheos login`, or `KYTHEOS_TOKEN` in CI), `domain-check` and `headers-check` run
//! on the Kytheos API with the organisation's limits and count in its usage; `--local` runs them
//! on this computer instead. Offline checks never send anything, signed in or not. See `auth.rs`.
//!
//! The paid checks (`secrets-check`, `dependency-check`, `config-check`) need a sign in and use
//! the organisation's credits: each shows its cost before it starts. See `scan.rs`.
//!
//! Every command accepts `--json`, `--no-color` and `--fail-on <severity>`; prompt-check and
//! mcp-check also accept `--sarif`. Exit codes: 0 clean, 1 findings at or above `--fail-on`,
//! 2 bad input, 3 internal error. See `output.rs`.

mod auth;
mod credits;
mod lock;
mod output;
mod sarif;
mod scan;
mod store;

mod mcp;

use std::io::Read;
use std::process::ExitCode;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use kytheos_core::net::{Http, HttpResponse, NetError};
use kytheos_core::{Report, Severity, Status};
use kytheos_doh::DohResolver;
use output::{exit_for, paint, print_json, status_color, worst_severity, FailOn};

/// Largest body we read from a response.
const MAX_BODY: usize = 64 * 1024;
/// The headers check reads only headers; a small body cap keeps a huge page cheap.
const MAX_HEADERS_BODY: usize = 16 * 1024;
/// Larger cap for the IANA RDAP bootstrap file (about 70 KB).
const MAX_BOOTSTRAP_BODY: usize = 512 * 1024;

#[derive(Parser)]
#[command(name = "kytheos", version, about = "Kytheos security checks")]
struct Cli {
    /// Print the full result as JSON on standard output (every command).
    #[arg(long, global = true)]
    json: bool,
    /// Turn colour off. Colour is also off when NO_COLOR is set or output is not a terminal.
    #[arg(long, global = true)]
    no_color: bool,
    /// Exit with code 1 when a finding is at least this severe (info, low, medium, high,
    /// critical). Without this flag findings never change the exit code.
    #[arg(long, global = true, value_enum, value_name = "SEVERITY")]
    fail_on: Option<FailOn>,
    /// Start paid runs without asking, whatever they cost (scripts and CI). Each paid run still
    /// prints its credit cost first.
    #[arg(long, global = true)]
    yes: bool,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Grade the email, DNS and web security of a domain from public information.
    DomainCheck {
        /// Domain to check, for example example.com
        domain: String,
        /// Run the check on this computer even when signed in.
        #[arg(long)]
        local: bool,
    },
    /// Find registered lookalikes of a domain (typos, other endings, look-alike characters).
    Lookalike {
        /// Your domain, for example example.com
        domain: String,
        /// Most DNS lookups to spend; the likeliest lookalikes are checked first.
        #[arg(long, default_value_t = 400)]
        max_lookups: usize,
    },
    /// Is this link or message a scam? Plain language verdict with the evidence.
    Guardian {
        #[command(subcommand)]
        input: GuardianInput,
    },
    /// Scan an MCP client config or tool list for risky servers and tools, offline.
    McpCheck {
        /// Config or tool list file, or - to read standard input.
        file: String,
        /// Print findings as SARIF 2.1.0 (for GitHub code scanning).
        #[arg(long, conflicts_with = "json")]
        sarif: bool,
    },
    /// Check the files that configure an AI agent (AGENTS.md, CLAUDE.md, rules files, Claude
    /// Code, VS Code, Cursor, Gemini and Codex settings, MCP configs), offline.
    AgentCheck {
        /// Files or folders to check, or - to read one file from standard input.
        /// A folder is searched for the agent files it holds. Defaults to the current folder.
        paths: Vec<String>,
    },
    /// Check pasted email headers for spoofing and phishing signs, offline. Headers only.
    EmailHeaderCheck {
        /// File with the raw email headers, or - (the default) to read standard input.
        #[arg(default_value = "-")]
        file: String,
    },
    /// Check a JWT (JWS or JWE) for weaknesses, offline. Decoded locally, never verified or sent.
    JwtCheck {
        /// The token, or - (the default) to read it from standard input. Standard input keeps
        /// the token out of your shell history and process list.
        #[arg(default_value = "-")]
        token: String,
    },
    /// Grade the security headers and cookies of one public web page, loaded once over HTTPS.
    HeadersCheck {
        /// The page, for example https://example.com/login or example.com
        url: String,
        /// Run the check on this computer even when signed in.
        #[arg(long)]
        local: bool,
    },
    /// Sign in to your Kytheos organisation: approve a code in the browser.
    Login {
        /// Print the link without opening the browser.
        #[arg(long)]
        no_browser: bool,
    },
    /// Show the organisation, plan and scopes this computer is signed in with.
    Whoami,
    /// Show your organisation's credits: what is available, the plan, expiry and recent use.
    Credits,
    /// Sign out: end the sign in at Kytheos and remove it from this computer.
    Logout,
    /// Paid, signed in: find leaked keys and tokens in a folder, file or zip. A folder is zipped
    /// here first, leaving out what .gitignore ignores.
    SecretsCheck {
        /// Folder, file or zip to check. Defaults to the current folder.
        path: Option<String>,
    },
    /// Paid, signed in: find known vulnerable packages (OSV) from a lockfile, an SBOM, a
    /// folder or a zip.
    DependencyCheck {
        /// Lockfile, SBOM, folder or zip. Defaults to the current folder.
        path: Option<String>,
    },
    /// Paid, signed in: find misconfigured Dockerfiles, Kubernetes, Terraform and cloud
    /// templates in a file, folder or zip.
    ConfigCheck {
        /// Config file, folder or zip. Defaults to the current folder.
        path: Option<String>,
    },
    /// Run the Kytheos MCP server on standard input and output, for AI assistants and IDEs.
    Mcp {
        /// Offer only the offline tools (prompt check and MCP config check).
        #[arg(long)]
        offline: bool,
    },
    /// Check a system prompt for weaknesses, offline. The prompt never leaves this computer.
    PromptCheck {
        /// File with the system prompt, or - to read standard input.
        file: String,
        /// Print findings as SARIF 2.1.0 (for GitHub code scanning).
        #[arg(long, conflicts_with = "json")]
        sarif: bool,
    },
}

#[derive(Subcommand)]
enum GuardianInput {
    /// Check one link.
    Link {
        /// The link, for example https://bit.ly/abc
        url: String,
    },
    /// Check a message and every link in it.
    Message {
        /// File with the message text, or - to read standard input.
        file: String,
    },
}

/// reqwest client that never follows redirects and caps body size.
struct NativeHttp(reqwest::Client, usize);

impl NativeHttp {
    fn new() -> Result<Self, reqwest::Error> {
        Self::with_cap(MAX_BODY)
    }

    fn with_cap(max_body: usize) -> Result<Self, reqwest::Error> {
        let client = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(10))
            .user_agent(concat!(
                "kytheos-cli/",
                env!("CARGO_PKG_VERSION"),
                " (+https://kytheos.com)"
            ))
            .build()?;
        Ok(Self(client, max_body))
    }
}

impl Http for NativeHttp {
    async fn get(&self, url: &str, headers: &[(&str, &str)]) -> Result<HttpResponse, NetError> {
        let mut req = self.0.get(url);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let resp = req.send().await.map_err(|e| {
            if e.is_timeout() {
                NetError::Timeout
            } else {
                NetError::Connect(e.to_string())
            }
        })?;
        let status = resp.status().as_u16();
        let headers = resp
            .headers()
            .iter()
            .map(|(k, v)| {
                (
                    k.as_str().to_ascii_lowercase(),
                    String::from_utf8_lossy(v.as_bytes()).into_owned(),
                )
            })
            .collect();
        // Read chunks only up to the cap instead of buffering the whole body.
        let mut resp = resp;
        let mut bytes: Vec<u8> = Vec::new();
        while bytes.len() < self.1 {
            match resp.chunk().await {
                Ok(Some(chunk)) => bytes.extend_from_slice(&chunk),
                Ok(None) => break,
                Err(e) => return Err(NetError::Invalid(e.to_string())),
            }
        }
        bytes.truncate(self.1);
        let body = String::from_utf8_lossy(&bytes).into_owned();
        Ok(HttpResponse {
            status,
            headers,
            body,
        })
    }
}

fn icon(s: Status) -> String {
    let label = match s {
        Status::Pass => "PASS",
        Status::Warn => "WARN",
        Status::Fail => "FAIL",
        Status::Info => "INFO",
        Status::Error => "ERR ",
    };
    paint(status_color(s), label)
}

fn print_report(r: &Report) {
    match r.score.grade {
        Some(g) => println!(
            "\n{}  grade {:?}  ({} of 100)\n",
            r.subject, g, r.score.points
        ),
        None => println!(
            "\n{}  not graded: some checks could not be completed. Try again later.\n",
            r.subject
        ),
    }
    for c in &r.checks {
        println!("[{}] {}: {}", icon(c.status), c.title, c.summary);
        for e in &c.evidence {
            println!("       {}: {}", e.source, e.observed);
        }
        if let Some(fix) = &c.fix {
            println!("       Fix: {fix}");
        }
    }
    let actions = r.actions();
    if !actions.is_empty() {
        println!("\nFix first:");
        for (i, c) in actions.iter().take(5).enumerate() {
            println!("  {}. {} ({:?})", i + 1, c.title, c.severity);
        }
    }
    println!("\nEngine {}", r.engine_version);
}

fn print_lookalikes(r: &kytheos_lookalike::LookalikeReport) {
    println!(
        "\n{}  {} registered lookalikes among {} checked ({} generated)\n",
        r.subject,
        r.findings.len(),
        r.checked,
        r.generated
    );
    for f in &r.findings {
        let shown = f.unicode.as_deref().unwrap_or(&f.domain);
        println!(
            "[{}] {}  ({})",
            paint(
                match f.risk {
                    kytheos_lookalike::Risk::High => 31,
                    kytheos_lookalike::Risk::Medium => 33,
                    kytheos_lookalike::Risk::Low => 36,
                },
                &format!("{:<6}", format!("{:?}", f.risk).to_uppercase())
            ),
            shown,
            f.technique_label
        );
        for e in &f.evidence {
            println!("         {e}");
        }
    }
    if r.incomplete {
        println!(
            "\nIncomplete: {} lookups failed and {} candidates were not checked.",
            r.errors,
            r.generated - r.checked
        );
    }
    println!("\nEngine {}", r.engine_version);
}

fn print_checks(checks: &[kytheos_core::Check], indent: &str) {
    for c in checks {
        println!("{indent}[{}] {}: {}", icon(c.status), c.title, c.summary);
        for e in &c.evidence {
            println!("{indent}       {}: {}", e.source, e.observed);
        }
        if let Some(fix) = &c.fix {
            println!("{indent}       Fix: {fix}");
        }
    }
}

fn verdict_text(v: kytheos_guardian::Verdict, incomplete: bool) -> String {
    let base = match v {
        kytheos_guardian::Verdict::HighRisk => "HIGH RISK: strong signs of a scam",
        kytheos_guardian::Verdict::Suspicious => "SUSPICIOUS: signs worth caution",
        kytheos_guardian::Verdict::NoWarningSigns => "NO WARNING SIGNS FOUND (not a guarantee)",
    };
    if incomplete {
        format!("{base}; some checks could not be completed")
    } else {
        base.to_string()
    }
}

fn print_link(r: &kytheos_guardian::LinkResult, indent: &str) {
    let host = r.host_unicode.as_deref().unwrap_or(&r.host);
    println!("{indent}{}  ({host})", r.link);
    if let Some(d) = &r.destination {
        println!("{indent}  opens {d}");
    }
    println!("{indent}  {}\n", verdict_text(r.verdict, r.incomplete));
    print_checks(&r.checks, indent);
}

async fn guardian(input: GuardianInput, json: bool, fail_on: Option<Severity>) -> ExitCode {
    let (web, doh_client, big) = match (
        NativeHttp::new(),
        NativeHttp::new(),
        NativeHttp::with_cap(MAX_BOOTSTRAP_BODY),
    ) {
        (Ok(a), Ok(b), Ok(c)) => (a, b, c),
        (Err(e), _, _) | (_, Err(e), _) | (_, _, Err(e)) => {
            eprintln!("Could not start the HTTP client: {e}");
            return ExitCode::from(output::EXIT_INTERNAL);
        }
    };
    let bootstrap = match big.get(kytheos_guardian::rdap::BOOTSTRAP_URL, &[]).await {
        Ok(r) if r.status == 200 => kytheos_guardian::Bootstrap::parse(&r.body).ok(),
        _ => None,
    };
    if bootstrap.is_none() {
        eprintln!("Note: the RDAP directory could not be loaded, so domain age is not checked.");
    }
    let dns = DohResolver::new(doh_client);
    let now_unix = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or_default();
    let env = kytheos_guardian::Env {
        dns: &dns,
        http: &web,
        rdap: bootstrap.as_ref(),
        now_unix,
    };
    match input {
        GuardianInput::Link { url } => match kytheos_guardian::check_link(&url, &env).await {
            Ok(r) => {
                if json {
                    if let Err(code) = print_json(&r) {
                        return code;
                    }
                } else {
                    println!();
                    print_link(&r, "");
                    println!("\nEngine {}", r.engine_version);
                }
                exit_for(worst_severity(&r.checks), fail_on)
            }
            Err(e) => {
                eprintln!("{e}");
                ExitCode::from(output::EXIT_BAD_INPUT)
            }
        },
        GuardianInput::Message { file } => {
            let text = match read_input(&file) {
                Ok(t) => t,
                Err(code) => return code,
            };
            match kytheos_guardian::check_message(&text, &env).await {
                Ok(r) => {
                    if json {
                        if let Err(code) = print_json(&r) {
                            return code;
                        }
                    } else {
                        println!("\nMessage ({} characters)", r.characters);
                        println!("{}\n", verdict_text(r.verdict, r.incomplete));
                        print_checks(&r.checks, "");
                        for l in &r.links {
                            println!();
                            print_link(l, "  ");
                        }
                        println!("\nEngine {}", r.engine_version);
                    }
                    let all = r
                        .checks
                        .iter()
                        .chain(r.links.iter().flat_map(|l| &l.checks));
                    exit_for(worst_severity(all), fail_on)
                }
                Err(e) => {
                    eprintln!("{e}");
                    ExitCode::from(output::EXIT_BAD_INPUT)
                }
            }
        }
    }
}

fn read_input(file: &str) -> Result<String, ExitCode> {
    let mut text = String::new();
    let read = if file == "-" {
        std::io::stdin().read_to_string(&mut text).map(|_| ())
    } else {
        std::fs::read_to_string(file).map(|t| text = t)
    };
    read.map(|_| text).map_err(|e| {
        eprintln!("Could not read {file}: {e}");
        ExitCode::from(output::EXIT_BAD_INPUT)
    })
}

/// How an offline command prints its result.
#[derive(Clone, Copy)]
struct Format {
    json: bool,
    sarif: bool,
    fail_on: Option<Severity>,
}

const OFFLINE_NOTE: &str = "Checked offline: nothing left this computer.";

fn mcp_check(file: &str, fmt: Format) -> ExitCode {
    let text = match read_input(file) {
        Ok(t) => t,
        Err(code) => return code,
    };
    match kytheos_mcpcheck::check_config(&text) {
        Ok(r) => {
            let shown = if fmt.sarif {
                let doc = sarif::from_report(&r.report, file, env!("CARGO_PKG_VERSION"));
                print_json(&doc)
            } else if fmt.json {
                print_json(&r)
            } else {
                print_report(&r.report);
                println!("{OFFLINE_NOTE}");
                Ok(())
            };
            if let Err(code) = shown {
                return code;
            }
            exit_for(worst_severity(&r.report.checks), fmt.fail_on)
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(output::EXIT_BAD_INPUT)
        }
    }
}

fn prompt_check(file: &str, fmt: Format) -> ExitCode {
    let text = match read_input(file) {
        Ok(t) => t,
        Err(code) => return code,
    };
    match kytheos_promptcheck::check_prompt(&text) {
        Ok(r) => {
            let shown = if fmt.sarif {
                let doc = sarif::from_report(&r.report, file, env!("CARGO_PKG_VERSION"));
                print_json(&doc)
            } else if fmt.json {
                print_json(&r)
            } else {
                print_report(&r.report);
                if !r.wording_assessed {
                    println!(
                        "\nWording checks cover English; this prompt was not graded on wording."
                    );
                }
                println!("{OFFLINE_NOTE}");
                Ok(())
            };
            if let Err(code) = shown {
                return code;
            }
            exit_for(worst_severity(&r.report.checks), fmt.fail_on)
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(output::EXIT_BAD_INPUT)
        }
    }
}

/// Lookalike risk expressed on the shared severity scale, for `--fail-on`.
fn risk_severity(r: kytheos_lookalike::Risk) -> Severity {
    match r {
        kytheos_lookalike::Risk::High => Severity::High,
        kytheos_lookalike::Risk::Medium => Severity::Medium,
        kytheos_lookalike::Risk::Low => Severity::Low,
    }
}

/// Agent files looked for in a folder, relative to it. Globs are one level deep.
const AGENT_FILES: &[&str] = &[
    "AGENTS.md",
    "AGENT.md",
    "AGENTS.local.md",
    "CLAUDE.md",
    "CLAUDE.local.md",
    "GEMINI.md",
    ".cursorrules",
    ".windsurfrules",
    ".mcp.json",
    ".github/copilot-instructions.md",
    ".github/instructions/*.instructions.md",
    ".cursor/rules/*.mdc",
    ".cursor/mcp.json",
    ".cursor/cli.json",
    ".cursor/hooks.json",
    ".windsurf/rules/*.md",
    ".claude/settings.json",
    ".claude/settings.local.json",
    ".claude/agents/*.md",
    ".claude/commands/*.md",
    ".vscode/settings.json",
    ".vscode/mcp.json",
    ".gemini/settings.json",
    ".codex/config.toml",
];

fn agent_files_in(dir: &std::path::Path) -> Vec<std::path::PathBuf> {
    let mut out = Vec::new();
    for pattern in AGENT_FILES {
        match pattern.split_once("/*") {
            Some((sub, suffix)) => {
                let Ok(entries) = std::fs::read_dir(dir.join(sub)) else {
                    continue;
                };
                let mut found: Vec<std::path::PathBuf> = entries
                    .filter_map(|e| e.ok().map(|e| e.path()))
                    .filter(|p| p.is_file())
                    .filter(|p| p.to_string_lossy().ends_with(suffix))
                    .collect();
                found.sort();
                out.extend(found);
            }
            None => {
                let p = dir.join(pattern);
                if p.is_file() {
                    out.push(p);
                }
            }
        }
    }
    out
}

fn agent_check(paths: &[String], json: bool, fail_on: Option<Severity>) -> ExitCode {
    let paths: Vec<String> = if paths.is_empty() {
        vec![".".to_string()]
    } else {
        paths.to_vec()
    };
    let mut files: Vec<kytheos_agentcheck::AgentFile> = Vec::new();
    for p in &paths {
        if p == "-" {
            match read_input("-") {
                Ok(t) => files.push(kytheos_agentcheck::AgentFile::new("pasted file", t)),
                Err(code) => return code,
            }
            continue;
        }
        let path = std::path::Path::new(p);
        let list = if path.is_dir() {
            let found = agent_files_in(path);
            if found.is_empty() {
                eprintln!("No agent files found in {p}.");
            }
            found
        } else {
            vec![path.to_path_buf()]
        };
        for f in list {
            let shown = f
                .strip_prefix(path)
                .ok()
                .filter(|r| !r.as_os_str().is_empty())
                .unwrap_or(&f)
                .to_string_lossy()
                .replace('\\', "/");
            match std::fs::read_to_string(&f) {
                Ok(t) => files.push(kytheos_agentcheck::AgentFile::new(shown, t)),
                Err(e) => {
                    eprintln!("Could not read {}: {e}", f.display());
                    return ExitCode::from(output::EXIT_BAD_INPUT);
                }
            }
        }
    }
    if files.len() > kytheos_agentcheck::MAX_FILES {
        eprintln!(
            "Found {} files; checking the first {}.",
            files.len(),
            kytheos_agentcheck::MAX_FILES
        );
        files.truncate(kytheos_agentcheck::MAX_FILES);
    }
    match kytheos_agentcheck::check_files(&files) {
        Ok(r) if json => match print_json(&r) {
            Ok(()) => exit_for(worst_severity(&r.report.checks), fail_on),
            Err(code) => code,
        },
        Ok(r) => {
            println!();
            for f in &r.files {
                println!(
                    "  {}  ({}{})",
                    f.name,
                    f.kind,
                    if f.read { "" } else { ", could not be read" }
                );
            }
            print_report(&r.report);
            if !r.wording_assessed {
                println!("\nWording checks cover English; some files were not graded on wording.");
            }
            exit_for(worst_severity(&r.report.checks), fail_on)
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(output::EXIT_BAD_INPUT)
        }
    }
}

fn jwt_check(token: &str, json: bool, fail_on: Option<Severity>) -> ExitCode {
    let limit = kytheos_jwtcheck::MAX_TOKEN_BYTES as u64 + 1;
    let text = if token == "-" {
        let mut bytes = Vec::new();
        if let Err(e) = std::io::stdin().take(limit).read_to_end(&mut bytes) {
            eprintln!("Could not read standard input: {e}");
            return ExitCode::from(output::EXIT_BAD_INPUT);
        }
        String::from_utf8_lossy(&bytes).into_owned()
    } else {
        token.to_string()
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64);
    match kytheos_jwtcheck::check_token(&text, now) {
        Ok(r) if json => match print_json(&r) {
            Ok(()) => exit_for(worst_severity(&r.report.checks), fail_on),
            Err(code) => code,
        },
        Ok(r) => {
            print_report(&r.report);
            println!("\nDecoded on this computer only. The signature was not verified.");
            if r.kind == kytheos_jwtcheck::Kind::Jwe {
                println!(
                    "The token is encrypted, so only its header was checked and no grade is given."
                );
            }
            exit_for(worst_severity(&r.report.checks), fail_on)
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(output::EXIT_BAD_INPUT)
        }
    }
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    output::init_color(cli.no_color);
    let json = cli.json;
    let fail_on: Option<Severity> = cli.fail_on.map(Severity::from);
    let paid = scan::RunOptions {
        json,
        fail_on,
        yes: cli.yes,
    };
    match cli.command {
        Command::DomainCheck { domain, local } => {
            let domain = match kytheos_domain::normalise(&domain) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(output::EXIT_BAD_INPUT);
                }
            };
            if !local {
                match remote_bearer() {
                    Err(code) => return code,
                    Ok(Some(bearer)) => {
                        return remote_domain_check(&domain, bearer, json, fail_on).await
                    }
                    Ok(None) => {}
                }
            }
            let (web, doh_client) = match (NativeHttp::new(), NativeHttp::new()) {
                (Ok(a), Ok(b)) => (a, b),
                (Err(e), _) | (_, Err(e)) => {
                    eprintln!("Could not start the HTTP client: {e}");
                    return ExitCode::from(output::EXIT_INTERNAL);
                }
            };
            let dns = DohResolver::new(doh_client);
            let report = kytheos_domain::check_domain(&domain, &dns, &web).await;
            if json {
                if let Err(code) = print_json(&report) {
                    return code;
                }
            } else {
                print_report(&report);
            }
            exit_for(worst_severity(&report.checks), fail_on)
        }
        Command::Lookalike {
            domain,
            max_lookups,
        } => {
            let domain = match kytheos_domain::normalise(&domain) {
                Ok(d) => d,
                Err(e) => {
                    eprintln!("{e}");
                    return ExitCode::from(output::EXIT_BAD_INPUT);
                }
            };
            let client = match NativeHttp::new() {
                Ok(c) => c,
                Err(e) => {
                    eprintln!("Could not start the HTTP client: {e}");
                    return ExitCode::from(output::EXIT_INTERNAL);
                }
            };
            let dns = DohResolver::new(client);
            let report = kytheos_lookalike::scan(&domain, &dns, max_lookups).await;
            if json {
                if let Err(code) = print_json(&report) {
                    return code;
                }
            } else {
                print_lookalikes(&report);
            }
            let worst = report.findings.iter().map(|f| risk_severity(f.risk)).max();
            exit_for(worst, fail_on)
        }
        Command::Guardian { input } => guardian(input, json, fail_on).await,
        Command::PromptCheck { file, sarif } => prompt_check(
            &file,
            Format {
                json,
                sarif,
                fail_on,
            },
        ),
        Command::McpCheck { file, sarif } => mcp_check(
            &file,
            Format {
                json,
                sarif,
                fail_on,
            },
        ),
        Command::Mcp { offline } => mcp::serve(offline).await,
        Command::EmailHeaderCheck { file } => email_header_check(&file, json, fail_on),
        Command::JwtCheck { token } => jwt_check(&token, json, fail_on),
        Command::AgentCheck { paths } => agent_check(&paths, json, fail_on),
        Command::HeadersCheck { url, local } => headers_check(&url, local, json, fail_on).await,
        Command::Login { no_browser } => auth::login(no_browser, json).await,
        Command::Whoami => auth::whoami(json).await,
        Command::Credits => credits::show(json).await,
        Command::Logout => auth::logout(json).await,
        Command::SecretsCheck { path } => scan::run(scan::Tool::Secrets, path, paid).await,
        Command::DependencyCheck { path } => scan::run(scan::Tool::Dependency, path, paid).await,
        Command::ConfigCheck { path } => scan::run(scan::Tool::Config, path, paid).await,
    }
}

/// The bearer to use for a network check, or `None` to run it locally (not signed in).
fn remote_bearer() -> Result<Option<auth::Bearer>, ExitCode> {
    match auth::signed_in() {
        Ok(found) => Ok(found.map(auth::Bearer::new)),
        Err(f) => Err(f.exit()),
    }
}

const REMOTE_NOTE: &str =
    "Checked on the Kytheos API with your sign in. Add --local to run it on this computer.";

async fn remote_get<T: serde::de::DeserializeOwned>(
    path_and_query: &str,
    mut bearer: auth::Bearer,
) -> Result<T, ExitCode> {
    let api = auth::api_url().map_err(auth::Fail::exit)?;
    let http = auth::client().map_err(auth::Fail::exit)?;
    let value = auth::api_get(&http, &mut bearer, &format!("{api}{path_and_query}"))
        .await
        .map_err(auth::Fail::exit)?;
    serde_json::from_value(value).map_err(|_| {
        eprintln!("The Kytheos API sent a result this version of kytheos does not understand. Update kytheos, or add --local.");
        ExitCode::from(output::EXIT_INTERNAL)
    })
}

fn query(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

async fn remote_domain_check(
    domain: &str,
    bearer: auth::Bearer,
    json: bool,
    fail_on: Option<Severity>,
) -> ExitCode {
    let path = format!("/v1/domain-check?{}", query(&[("domain", domain)]));
    let report: Report = match remote_get(&path, bearer).await {
        Ok(r) => r,
        Err(code) => return code,
    };
    if json {
        if let Err(code) = print_json(&report) {
            return code;
        }
    } else {
        print_report(&report);
        eprintln!("{REMOTE_NOTE}");
    }
    exit_for(worst_severity(&report.checks), fail_on)
}

async fn headers_check(
    input: &str,
    local: bool,
    json: bool,
    fail_on: Option<Severity>,
) -> ExitCode {
    let parsed = match kytheos_headers::parse(input) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("{e}");
            return ExitCode::from(output::EXIT_BAD_INPUT);
        }
    };
    if !local {
        match remote_bearer() {
            Err(code) => return code,
            Ok(Some(bearer)) => {
                let path = format!("/v1/headers-check?{}", query(&[("url", input.trim())]));
                return match remote_get::<kytheos_headers::HeadersResult>(&path, bearer).await {
                    Ok(r) => {
                        let code = print_headers(&r, json, fail_on);
                        if !json {
                            eprintln!("{REMOTE_NOTE}");
                        }
                        code
                    }
                    Err(code) => code,
                };
            }
            Ok(None) => {}
        }
    }
    let (web, doh_client) = match (NativeHttp::with_cap(MAX_HEADERS_BODY), NativeHttp::new()) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) => {
            eprintln!("Could not start the HTTP client: {e}");
            return ExitCode::from(output::EXIT_INTERNAL);
        }
    };
    let dns = DohResolver::new(doh_client);
    let r = kytheos_headers::check(&parsed, &dns, &web).await;
    print_headers(&r, json, fail_on)
}

fn print_headers(
    r: &kytheos_headers::HeadersResult,
    json: bool,
    fail_on: Option<Severity>,
) -> ExitCode {
    if json {
        if let Err(code) = print_json(r) {
            return code;
        }
    } else {
        if r.upgraded_from_http {
            println!("\nChecked over HTTPS: {}", r.url);
        }
        for h in &r.redirects {
            println!("  {} answered {} to {}", h.url, h.status, h.location);
        }
        print_report(&r.report);
        println!("One GET request per address, redirects followed up to 5 times, HTTPS only.");
    }
    exit_for(worst_severity(&r.report.checks), fail_on)
}

fn email_header_check(file: &str, json: bool, fail_on: Option<Severity>) -> ExitCode {
    // Read at most one byte over the cap, so a huge file is rejected without loading it all.
    let limit = kytheos_emailcheck::MAX_HEADER_BYTES as u64 + 1;
    let mut bytes = Vec::new();
    let read = if file == "-" {
        std::io::stdin()
            .take(limit)
            .read_to_end(&mut bytes)
            .map(|_| ())
    } else {
        std::fs::File::open(file).and_then(|f| f.take(limit).read_to_end(&mut bytes).map(|_| ()))
    };
    if let Err(e) = read {
        eprintln!("Could not read {file}: {e}");
        return ExitCode::from(output::EXIT_BAD_INPUT);
    }
    match kytheos_emailcheck::check_header_bytes(&bytes) {
        Ok(r) if json => match print_json(&r) {
            Ok(()) => exit_for(worst_severity(&r.report.checks), fail_on),
            Err(code) => code,
        },
        Ok(r) => {
            print_report(&r.report);
            if !r.authentication_assessed {
                println!("\nSome SPF, DKIM or DMARC results are missing from these headers, so the grade is withheld.");
            }
            exit_for(worst_severity(&r.report.checks), fail_on)
        }
        Err(e) => {
            eprintln!("{e}");
            ExitCode::from(output::EXIT_BAD_INPUT)
        }
    }
}

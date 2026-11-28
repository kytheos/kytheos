//! The Kytheos tools: fixed definitions, strict argument checks and the engine calls.
//!
//! Every definition is a literal in this file. Nothing from a request, a result or the
//! environment is ever written into a name, title, description or schema, so the tool
//! list a client approved cannot change under it (no "rug pull"). `tests.rs` pins a hash
//! of the whole list: a change shows up in review as a changed constant.

use kytheos_guardian::{Env, LinkError, MessageError, MAX_MESSAGE_CHARS};
use serde_json::{json, Map, Value};

use crate::output::{self, Summary};
use crate::Host;

/// Longest domain name (RFC 1035).
pub const MAX_DOMAIN_CHARS: usize = 253;
/// Highest lookalike page number accepted. Real domains have far fewer pages; this only
/// bounds the number before the engine works out the true page count.
pub const MAX_PAGE: u64 = 10_000;

/// The tools this server can offer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToolName {
    GuardianCheck,
    DomainCheck,
    LookalikeDomains,
    PromptCheck,
    McpConfigCheck,
    /// Paid, signed in only (src/paid.rs).
    SecretsCheck,
    DependencyCheck,
    ConfigCheck,
    ScanResult,
}

impl ToolName {
    /// In the order `tools/list` returns them.
    pub const ALL: [ToolName; 5] = [
        ToolName::GuardianCheck,
        ToolName::DomainCheck,
        ToolName::LookalikeDomains,
        ToolName::PromptCheck,
        ToolName::McpConfigCheck,
    ];

    /// The paid tools, listed only when the host holds a Kytheos token, in this order.
    pub const PAID: [ToolName; 4] = [
        ToolName::SecretsCheck,
        ToolName::DependencyCheck,
        ToolName::ConfigCheck,
        ToolName::ScanResult,
    ];

    /// True for the paid tools.
    pub fn is_paid(self) -> bool {
        ToolName::PAID.contains(&self)
    }

    pub fn as_str(self) -> &'static str {
        match self {
            ToolName::GuardianCheck => "guardian_check",
            ToolName::DomainCheck => "domain_check",
            ToolName::LookalikeDomains => "lookalike_domains",
            ToolName::PromptCheck => "prompt_check",
            ToolName::McpConfigCheck => "mcp_config_check",
            ToolName::SecretsCheck => "secrets_check",
            ToolName::DependencyCheck => "dependency_check",
            ToolName::ConfigCheck => "config_check",
            ToolName::ScanResult => "scan_result",
        }
    }

    pub fn from_name(name: &str) -> Option<ToolName> {
        ToolName::ALL
            .into_iter()
            .chain(ToolName::PAID)
            .find(|t| t.as_str() == name)
    }

    /// False for the offline tools, which never touch the network.
    pub fn uses_network(self) -> bool {
        !matches!(self, ToolName::PromptCheck | ToolName::McpConfigCheck)
    }

    fn title(self) -> &'static str {
        match self {
            ToolName::GuardianCheck => "Guardian scam check",
            ToolName::DomainCheck => "Domain security check",
            ToolName::LookalikeDomains => "Lookalike domain finder",
            ToolName::PromptCheck => "AI prompt safety check",
            ToolName::McpConfigCheck => "MCP config check",
            ToolName::SecretsCheck => "Secrets check (paid)",
            ToolName::DependencyCheck => "Dependency check (paid)",
            ToolName::ConfigCheck => "Config check (paid)",
            ToolName::ScanResult => "Scan result",
        }
    }

    fn description(self) -> &'static str {
        match self {
            ToolName::GuardianCheck => {
                "Checks a link or a message someone received for signs of a scam: brand and \
                 government impersonation, lookalike addresses, newly registered domains, link \
                 shorteners, app files, and requests for codes, passwords or payment. Returns a \
                 verdict (high_risk, suspicious or no_warning_signs) with the evidence for each \
                 finding and what to do. It never opens the link; it only queries public DNS, \
                 the domain registry (RDAP) and known link shorteners. It never calls a link \
                 safe. Pass exactly one of link or message."
            }
            ToolName::DomainCheck => {
                "Grades the email, DNS and web security of a public domain from public \
                 information: SPF, DKIM, DMARC, MTA-STS, TLS-RPT, DNSSEC, CAA, HTTPS, redirects \
                 and security headers. Returns a grade from A to F with every check, its \
                 evidence and a fix. Queries public DNS and makes three plain GET requests to \
                 the domain (home page over HTTPS and HTTP, MTA-STS policy). Not graded when a \
                 check could not be completed."
            }
            ToolName::LookalikeDomains => {
                "Finds registered lookalikes of a domain: other endings, typos, lookalike \
                 characters from any script, and brand plus word names. Says whether each is \
                 set up for a website or for email and how risky it is. Queries public DNS \
                 only; nothing is contacted on the lookalike domains. Results come in pages: \
                 start with page 0 and pass next_page from the result to continue."
            }
            ToolName::PromptCheck => {
                "Reviews the system prompt of an AI assistant or agent for weaknesses: \
                 secrets in the prompt, hidden characters, instructions that untrusted input \
                 could override, tools used without confirmation, an over broad role, ways to \
                 leak data and internal details. Returns a grade with evidence and fixes. \
                 Static analysis only: no model is called, nothing is stored, and secrets are \
                 masked in the result. Wording checks cover English."
            }
            ToolName::McpConfigCheck => {
                "Scans an MCP client config or an MCP server tool list, passed as text, for \
                 risks: hidden instructions in tool descriptions, plain text secrets, unpinned \
                 or lookalike packages, code fetched at run time, broad file system access, \
                 command execution tools, unencrypted connections and tools set to run with no \
                 approval. Returns a grade with evidence and fixes. Nothing is run, installed \
                 or contacted, nothing is stored, and secrets are masked in the result."
            }
            ToolName::SecretsCheck => {
                "Finds leaked keys, tokens and passwords in code on the Kytheos scanner (gitleaks \
                 rules). Paid: each run uses your organisation's credits at the price on its \
                 Credits page. Pass files as text, or (local server only) a path to a file or \
                 folder, which is zipped respecting .gitignore. Found secrets are masked in the \
                 report, and the upload is deleted when the scan ends."
            }
            ToolName::DependencyCheck => {
                "Finds known vulnerable packages (OSV database) in lockfiles, SBOMs or a project \
                 on the Kytheos scanner. Paid: each run uses your organisation's credits at the \
                 price on its Credits page. Pass files as text, or (local server only) a path to \
                 a lockfile or folder. The upload is deleted when the scan ends."
            }
            ToolName::ConfigCheck => {
                "Finds misconfigured Dockerfiles, Kubernetes manifests, Terraform and cloud \
                 templates on the Kytheos scanner. Paid: each run uses your organisation's credits \
                 at the price on its Credits page. Pass files as text, or (local server only) a \
                 path to a file or folder. The upload is deleted when the scan ends."
            }
            ToolName::ScanResult => {
                "Gets the report of a paid scan that was still running when its tool returned. \
                 Pass the tool and the job id from that result. Uses no credits."
            }
        }
    }

    fn input_schema(self) -> Value {
        match self {
            ToolName::GuardianCheck => json!({
                "type": "object",
                "properties": {
                    "link": {
                        "type": "string",
                        "description": "One web link to check, for example https://example.com/login.",
                        "minLength": 1,
                        "maxLength": kytheos_guardian::link::MAX_LINK_CHARS
                    },
                    "message": {
                        "type": "string",
                        "description": "The text of a message (SMS, email, chat) to check, including any links in it.",
                        "minLength": 1,
                        "maxLength": MAX_MESSAGE_CHARS
                    }
                },
                "minProperties": 1,
                "maxProperties": 1,
                "additionalProperties": false
            }),
            ToolName::DomainCheck => json!({
                "type": "object",
                "properties": {
                    "domain": {
                        "type": "string",
                        "description": "A public domain name without a scheme or path, for example example.com. Internationalised names are accepted.",
                        "minLength": 1,
                        "maxLength": MAX_DOMAIN_CHARS
                    }
                },
                "required": ["domain"],
                "additionalProperties": false
            }),
            ToolName::LookalikeDomains => json!({
                "type": "object",
                "properties": {
                    "domain": {
                        "type": "string",
                        "description": "Your domain name, for example example.com.",
                        "minLength": 1,
                        "maxLength": MAX_DOMAIN_CHARS
                    },
                    "page": {
                        "type": "integer",
                        "description": "Page of candidates to check, from 0. Defaults to 0.",
                        "minimum": 0,
                        "maximum": MAX_PAGE
                    }
                },
                "required": ["domain"],
                "additionalProperties": false
            }),
            ToolName::PromptCheck => json!({
                "type": "object",
                "properties": {
                    "prompt": {
                        "type": "string",
                        "description": "The full system prompt to review.",
                        "minLength": 1,
                        "maxLength": kytheos_promptcheck::MAX_PROMPT_CHARS
                    }
                },
                "required": ["prompt"],
                "additionalProperties": false
            }),
            ToolName::McpConfigCheck => json!({
                "type": "object",
                "properties": {
                    "config": {
                        "type": "string",
                        "description": "The MCP client config file or a tools/list result, as JSON text. JSON with comments is accepted.",
                        "minLength": 1,
                        "maxLength": kytheos_mcpcheck::MAX_INPUT_CHARS
                    }
                },
                "required": ["config"],
                "additionalProperties": false
            }),
            ToolName::SecretsCheck | ToolName::DependencyCheck | ToolName::ConfigCheck => json!({
                "type": "object",
                "properties": {
                    "files": {
                        "type": "array",
                        "description": "The files to check, each with its relative path and its text content.",
                        "minItems": 1,
                        "maxItems": crate::paid::MAX_FILES,
                        "items": {
                            "type": "object",
                            "properties": {
                                "path": {
                                    "type": "string",
                                    "description": "Relative path, for example src/app.js.",
                                    "minLength": 1,
                                    "maxLength": crate::paid::MAX_PATH_CHARS
                                },
                                "content": {
                                    "type": "string",
                                    "description": "The file's text.",
                                    "maxLength": crate::paid::MAX_CONTENT_CHARS
                                }
                            },
                            "required": ["path", "content"],
                            "additionalProperties": false
                        }
                    },
                    "path": {
                        "type": "string",
                        "description": "Local server only: a file or folder on this computer to zip and check.",
                        "minLength": 1,
                        "maxLength": 1024
                    }
                },
                "minProperties": 1,
                "maxProperties": 1,
                "additionalProperties": false
            }),
            ToolName::ScanResult => json!({
                "type": "object",
                "properties": {
                    "tool": {
                        "type": "string",
                        "description": "The check that started the scan.",
                        "enum": ["secrets-check", "dependency-check", "config-check"],
                        "maxLength": 20
                    },
                    "id": {
                        "type": "string",
                        "description": "The job id from the scan's result.",
                        "minLength": 32,
                        "maxLength": 32
                    }
                },
                "required": ["tool", "id"],
                "additionalProperties": false
            }),
        }
    }

    /// The `Tool` object for `tools/list`.
    pub fn definition(self) -> Value {
        json!({
            "name": self.as_str(),
            "title": self.title(),
            "description": self.description(),
            "inputSchema": self.input_schema(),
            "annotations": {
                "title": self.title(),
                // Paid runs change nothing on your side but do spend credits, so they are not
                // marked read only or idempotent.
                "readOnlyHint": !self.is_paid() || self == ToolName::ScanResult,
                "destructiveHint": false,
                "idempotentHint": !self.is_paid() || self == ToolName::ScanResult,
                "openWorldHint": self.uses_network()
            }
        })
    }
}

/// An argument problem, reported to the model as a tool error so it can correct the call.
type ArgError = String;

/// Check the arguments against the tool's schema: only known fields, the right types and
/// the length limits. Lengths are counted in characters, as JSON Schema does.
fn only_fields(args: &Map<String, Value>, allowed: &[&str]) -> Result<(), ArgError> {
    for k in args.keys() {
        if !allowed.contains(&k.as_str()) {
            let shown: String = k
                .chars()
                .filter(|c| c.is_alphanumeric() || *c == '_')
                .take(40)
                .collect();
            return Err(format!(
                "Unknown argument \"{shown}\". Allowed: {}.",
                allowed.join(", ")
            ));
        }
    }
    Ok(())
}

fn string_arg<'a>(
    args: &'a Map<String, Value>,
    field: &str,
    max_chars: usize,
) -> Result<Option<&'a str>, ArgError> {
    match args.get(field) {
        None => Ok(None),
        Some(Value::String(s)) => {
            if s.trim().is_empty() {
                return Err(format!("{field} is empty."));
            }
            if s.chars().count() > max_chars {
                return Err(format!("{field} is longer than {max_chars} characters."));
            }
            Ok(Some(s))
        }
        Some(_) => Err(format!("{field} must be a string.")),
    }
}

fn required<'a>(
    args: &'a Map<String, Value>,
    field: &str,
    max_chars: usize,
) -> Result<&'a str, ArgError> {
    string_arg(args, field, max_chars)?.ok_or_else(|| format!("{field} is required."))
}

/// Run a tool. Always returns a `CallToolResult`: argument and engine errors come back
/// with `isError`, so the model can read them and correct the call.
pub async fn call<H: Host>(tool: ToolName, args: &Map<String, Value>, host: &H) -> Value {
    match run(tool, args, host).await {
        Ok(v) => v,
        Err(message) => output::error(tool, &message),
    }
}

async fn run<H: Host>(
    tool: ToolName,
    args: &Map<String, Value>,
    host: &H,
) -> Result<Value, String> {
    if tool.is_paid() {
        return run_paid(tool, args, host).await;
    }
    // Validate everything before the rate limit and before any engine runs.
    let input = Input::parse(tool, args)?;
    if !host.admit(tool).await {
        return Err("Too many checks from your network. Wait a minute and try again.".to_string());
    }
    match input {
        Input::Domain(d) => {
            let report = kytheos_domain::check_domain(&d, host.dns(), host.web()).await;
            Ok(output::result(
                tool,
                &report,
                Summary::report(&report, "Domain security check"),
            ))
        }
        Input::Lookalike(d, page) => {
            let size = host.lookalike_page_size().max(1);
            let pages = kytheos_lookalike::candidates(&d)
                .len()
                .div_ceil(size)
                .max(1);
            if page >= pages {
                return Err(format!(
                    "page must be a number from 0 to {} for this domain.",
                    pages - 1
                ));
            }
            let r = kytheos_lookalike::scan_page(&d, host.dns(), page, size).await;
            let summary = Summary::lookalike(&r);
            Ok(output::result(tool, &r, summary))
        }
        Input::Link(l) => {
            let rdap = host.rdap().await;
            let env = Env {
                dns: host.dns(),
                http: host.web(),
                rdap: rdap.as_ref(),
                now_unix: host.now_unix(),
            };
            let r = kytheos_guardian::check_link(&l, &env)
                .await
                .map_err(|e: LinkError| e.to_string())?;
            let summary = Summary::verdict("link", r.verdict, r.incomplete);
            Ok(output::result(tool, &r, summary))
        }
        Input::Message(m) => {
            let rdap = host.rdap().await;
            let env = Env {
                dns: host.dns(),
                http: host.web(),
                rdap: rdap.as_ref(),
                now_unix: host.now_unix(),
            };
            let r = kytheos_guardian::check_message(&m, &env)
                .await
                .map_err(|e: MessageError| e.to_string())?;
            let summary = Summary::verdict("message", r.verdict, r.incomplete);
            Ok(output::result(tool, &r, summary))
        }
        Input::Prompt(p) => {
            let r = kytheos_promptcheck::check_prompt(&p).map_err(|e| e.to_string())?;
            let mut summary = Summary::report(&r.report, "Prompt safety check");
            if !r.wording_assessed {
                summary.note(
                    "The wording checks cover English; this prompt was not graded on wording.",
                );
            }
            Ok(output::result(tool, &r, summary))
        }
        Input::Config(c) => {
            let r = kytheos_mcpcheck::check_config(&c).map_err(|e| e.to_string())?;
            let mut summary = Summary::report(&r.report, "MCP config check");
            let count = |n: usize, one: &str, many: &str| {
                format!("{n} {}", if n == 1 { one } else { many })
            };
            summary.note(&format!(
                "Found {} and {}.",
                count(r.servers.len(), "server", "servers"),
                count(r.tools.len(), "tool", "tools")
            ));
            Ok(output::result(tool, &r, summary))
        }
    }
}

async fn run_paid<H: Host>(
    tool: ToolName,
    args: &Map<String, Value>,
    host: &H,
) -> Result<Value, String> {
    let input = crate::paid::parse(tool, args)?;
    if !host.admit(tool).await {
        return Err("Too many checks from your network. Wait a minute and try again.".to_string());
    }
    Ok(match input {
        crate::paid::PaidInput::Scan(t, upload) => {
            crate::paid::result(t, host.scan(t, upload).await?)
        }
        crate::paid::PaidInput::Result(t, id) => {
            crate::paid::result(t, host.scan_result(t, &id).await?)
        }
    })
}

/// Validated arguments.
enum Input {
    Domain(String),
    Lookalike(String, usize),
    Link(String),
    Message(String),
    Prompt(String),
    Config(String),
}

impl Input {
    fn parse(tool: ToolName, args: &Map<String, Value>) -> Result<Input, ArgError> {
        let domain = |args: &Map<String, Value>| -> Result<String, ArgError> {
            let d = required(args, "domain", MAX_DOMAIN_CHARS)?;
            kytheos_domain::normalise(d).map_err(|e| e.to_string())
        };
        match tool {
            ToolName::DomainCheck => {
                only_fields(args, &["domain"])?;
                Ok(Input::Domain(domain(args)?))
            }
            ToolName::LookalikeDomains => {
                only_fields(args, &["domain", "page"])?;
                let page = match args.get("page") {
                    None | Some(Value::Null) => 0,
                    Some(v) => match v.as_u64() {
                        Some(n) if n <= MAX_PAGE => n as usize,
                        _ => {
                            return Err(format!(
                                "page must be a whole number from 0 to {MAX_PAGE}."
                            ))
                        }
                    },
                };
                Ok(Input::Lookalike(domain(args)?, page))
            }
            ToolName::GuardianCheck => {
                only_fields(args, &["link", "message"])?;
                let link = string_arg(args, "link", kytheos_guardian::link::MAX_LINK_CHARS)?;
                let message = string_arg(args, "message", MAX_MESSAGE_CHARS)?;
                match (link, message) {
                    (Some(l), None) => {
                        kytheos_guardian::link::parse(l).map_err(|e| e.to_string())?;
                        Ok(Input::Link(l.to_string()))
                    }
                    (None, Some(m)) => Ok(Input::Message(m.to_string())),
                    _ => Err("Pass exactly one of link or message.".to_string()),
                }
            }
            ToolName::PromptCheck => {
                only_fields(args, &["prompt"])?;
                let p = required(args, "prompt", kytheos_promptcheck::MAX_PROMPT_CHARS)?;
                Ok(Input::Prompt(p.to_string()))
            }
            ToolName::McpConfigCheck => {
                only_fields(args, &["config"])?;
                let c = required(args, "config", kytheos_mcpcheck::MAX_INPUT_CHARS)?;
                Ok(Input::Config(c.to_string()))
            }
            // Paid tools are parsed in src/paid.rs and never reach here.
            _ => Err("Unknown tool.".to_string()),
        }
    }
}

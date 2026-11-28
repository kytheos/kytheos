//! The paid tools for signed in organisations (platform plan M4): `secrets_check`,
//! `dependency_check`, `config_check` and `scan_result`.
//!
//! They are listed only when the host has a Kytheos token (`KYTHEOS_TOKEN` for `kytheos mcp`,
//! an `Authorization: Bearer kx_...` header for mcp.kytheos.com). Each run uses the
//! organisation's credits on the Kytheos scanner, exactly like `kytheos secrets-check` and the
//! API. The files come either as text in the call (`files`, any host) or, for the local server
//! only, as a path on this computer (`path`), which the host zips respecting `.gitignore`.
//!
//! This module checks the arguments, packs `files` into a zip (stored, no compression) and
//! turns the host's answer into a tool result. The host does the network calls.

use kytheos_core::Report;
use serde_json::{json, Map, Value};

use crate::output::{self, Summary};
use crate::tools::ToolName;

/// Shown when a paid tool is called on a host without a token.
pub const NOT_SIGNED_IN: &str = "This is a paid check for signed in organisations. Set KYTHEOS_TOKEN (kytheos mcp) or send a Kytheos token (mcp.kytheos.com).";

/// Most files in one call, and the longest path.
pub const MAX_FILES: usize = 500;
pub const MAX_PATH_CHARS: usize = 300;
/// Most characters of file content in one call (the message cap is 768 KB).
pub const MAX_CONTENT_CHARS: usize = 600_000;

/// One of the scanner tools.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ScanTool {
    Secrets,
    Dependency,
    Config,
}

impl ScanTool {
    pub const ALL: [ScanTool; 3] = [ScanTool::Secrets, ScanTool::Dependency, ScanTool::Config];

    /// API path and credit product (`/v1/{product}`).
    pub fn product(self) -> &'static str {
        match self {
            ScanTool::Secrets => "secrets-check",
            ScanTool::Dependency => "dependency-check",
            ScanTool::Config => "config-check",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            ScanTool::Secrets => "Secrets check",
            ScanTool::Dependency => "Dependency check",
            ScanTool::Config => "Config check",
        }
    }

    pub fn zip_only(self) -> bool {
        matches!(self, ScanTool::Secrets)
    }

    fn from_product(s: &str) -> Option<ScanTool> {
        ScanTool::ALL.into_iter().find(|t| t.product() == s)
    }

    pub fn tool_name(self) -> ToolName {
        match self {
            ScanTool::Secrets => ToolName::SecretsCheck,
            ScanTool::Dependency => ToolName::DependencyCheck,
            ScanTool::Config => ToolName::ConfigCheck,
        }
    }
}

/// What the host uploads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScanInput {
    /// Already packed: a zip, or one file as it is.
    Upload {
        bytes: Vec<u8>,
        filename: String,
        content_type: &'static str,
    },
    /// A file or folder on this computer (local server only).
    Path(String),
}

/// What the host found.
#[derive(Debug, Clone, PartialEq)]
pub enum ScanOutcome {
    /// The finished job from the API: `{"id", "status": "done", "report"}`.
    Done(Value),
    /// Still running after the host stopped waiting.
    Running { id: String },
    /// The job failed (its credits are refunded by the API), or the API refused it.
    Failed(String),
}

/// Validated arguments of a paid tool.
pub enum PaidInput {
    Scan(ScanTool, ScanInput),
    Result(ScanTool, String),
}

fn safe_path(p: &str) -> bool {
    !p.is_empty()
        && p.chars().count() <= MAX_PATH_CHARS
        && !p.starts_with('/')
        && !p.contains('\\')
        && !p.contains(':')
        && p.split('/')
            .all(|seg| !seg.is_empty() && seg != "." && seg != "..")
        && !p.chars().any(char::is_control)
}

/// Check the arguments of a paid tool.
pub fn parse(tool: ToolName, args: &Map<String, Value>) -> Result<PaidInput, String> {
    if tool == ToolName::ScanResult {
        for k in args.keys() {
            if k != "tool" && k != "id" {
                return Err("Unknown argument. Allowed: tool, id.".into());
            }
        }
        let t = args
            .get("tool")
            .and_then(Value::as_str)
            .and_then(ScanTool::from_product)
            .ok_or("tool must be secrets-check, dependency-check or config-check.")?;
        let id = args
            .get("id")
            .and_then(Value::as_str)
            .filter(|id| id.len() == 32 && id.chars().all(|c| c.is_ascii_hexdigit()))
            .ok_or("id must be the 32 character job id a scan returned.")?;
        return Ok(PaidInput::Result(t, id.to_ascii_lowercase()));
    }
    let scan = match tool {
        ToolName::SecretsCheck => ScanTool::Secrets,
        ToolName::DependencyCheck => ScanTool::Dependency,
        ToolName::ConfigCheck => ScanTool::Config,
        _ => return Err("Not a paid tool.".into()),
    };
    for k in args.keys() {
        if k != "files" && k != "path" {
            return Err("Unknown argument. Allowed: files, path.".into());
        }
    }
    match (args.get("files"), args.get("path")) {
        (Some(files), None) => Ok(PaidInput::Scan(scan, pack(scan, files)?)),
        (None, Some(Value::String(p))) => {
            let p = p.trim();
            if p.is_empty() || p.chars().count() > 1024 || p.chars().any(char::is_control) {
                return Err("path must be one file or folder path.".into());
            }
            Ok(PaidInput::Scan(scan, ScanInput::Path(p.to_string())))
        }
        (None, Some(_)) => Err("path must be a string.".into()),
        _ => Err("Pass exactly one of files or path.".into()),
    }
}

/// Pack `files` ([{path, content}]) for upload: one file as it is (dependency and config
/// checks), otherwise a zip.
fn pack(tool: ScanTool, files: &Value) -> Result<ScanInput, String> {
    let list = files
        .as_array()
        .filter(|a| !a.is_empty() && a.len() <= MAX_FILES)
        .ok_or(format!("files must be a list of 1 to {MAX_FILES} files."))?;
    let mut entries: Vec<(String, String)> = Vec::new();
    let mut total = 0usize;
    for f in list {
        let obj = f.as_object().ok_or("Each file needs path and content.")?;
        if obj.keys().any(|k| k != "path" && k != "content") {
            return Err("Each file has only path and content.".into());
        }
        let path = obj
            .get("path")
            .and_then(Value::as_str)
            .filter(|p| safe_path(p))
            .ok_or("Each path must be relative, like src/app.js, without .. or a drive.")?;
        let content = obj
            .get("content")
            .and_then(Value::as_str)
            .ok_or("Each file needs its content as text.")?;
        total += content.chars().count();
        if total > MAX_CONTENT_CHARS {
            return Err(format!(
                "The files hold more than {MAX_CONTENT_CHARS} characters. Send fewer files, or use kytheos secrets-check on the folder."
            ));
        }
        if entries.iter().any(|(p, _)| p == path) {
            return Err("Each path can appear once.".into());
        }
        entries.push((path.to_string(), content.to_string()));
    }
    if entries.len() == 1 && !tool.zip_only() {
        let (path, content) = entries.remove(0);
        if content.is_empty() {
            return Err("The file is empty.".into());
        }
        let filename = path.rsplit('/').next().unwrap_or("upload").to_string();
        return Ok(ScanInput::Upload {
            bytes: content.into_bytes(),
            filename,
            content_type: "application/octet-stream",
        });
    }
    let refs: Vec<(&str, &[u8])> = entries
        .iter()
        .map(|(p, c)| (p.as_str(), c.as_bytes()))
        .collect();
    Ok(ScanInput::Upload {
        bytes: zip_stored(&refs),
        filename: "files.zip".into(),
        content_type: "application/zip",
    })
}

/* ───────────── A minimal zip writer (stored entries, CRC-32) ───────────── */

fn crc32(data: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

/// A zip of these entries, stored without compression (APPNOTE 6.3.10, no zip64: the input is
/// capped far below 4 GB). Names are UTF-8 (general purpose bit 11).
pub fn zip_stored(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut out: Vec<u8> = Vec::new();
    let mut central: Vec<u8> = Vec::new();
    let le16 = |v: &mut Vec<u8>, n: u16| v.extend_from_slice(&n.to_le_bytes());
    let le32 = |v: &mut Vec<u8>, n: u32| v.extend_from_slice(&n.to_le_bytes());
    for (name, data) in entries {
        let offset = out.len() as u32;
        let crc = crc32(data);
        let size = data.len() as u32;
        let name_len = name.len() as u16;
        // Local file header.
        le32(&mut out, 0x0403_4b50);
        le16(&mut out, 20); // version needed
        le16(&mut out, 0x0800); // UTF-8 names
        le16(&mut out, 0); // stored
        le16(&mut out, 0); // time
        le16(&mut out, 0x21); // date: 1980-01-01
        le32(&mut out, crc);
        le32(&mut out, size);
        le32(&mut out, size);
        le16(&mut out, name_len);
        le16(&mut out, 0);
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(data);
        // Central directory entry.
        le32(&mut central, 0x0201_4b50);
        le16(&mut central, 20);
        le16(&mut central, 20);
        le16(&mut central, 0x0800);
        le16(&mut central, 0);
        le16(&mut central, 0);
        le16(&mut central, 0x21);
        le32(&mut central, crc);
        le32(&mut central, size);
        le32(&mut central, size);
        le16(&mut central, name_len);
        le16(&mut central, 0);
        le16(&mut central, 0);
        le16(&mut central, 0);
        le16(&mut central, 0);
        le32(&mut central, 0);
        le32(&mut central, offset);
        central.extend_from_slice(name.as_bytes());
    }
    let cd_offset = out.len() as u32;
    let cd_size = central.len() as u32;
    out.extend_from_slice(&central);
    le32(&mut out, 0x0605_4b50);
    le16(&mut out, 0);
    le16(&mut out, 0);
    le16(&mut out, entries.len() as u16);
    le16(&mut out, entries.len() as u16);
    le32(&mut out, cd_size);
    le32(&mut out, cd_offset);
    le16(&mut out, 0);
    out
}

/* ───────────── Results ───────────── */

/// The tool result for what the host found.
pub fn result(tool: ScanTool, outcome: ScanOutcome) -> Value {
    let name = tool.tool_name();
    match outcome {
        ScanOutcome::Done(job) => {
            let report: Option<Report> = job
                .get("report")
                .cloned()
                .and_then(|r| serde_json::from_value(r).ok());
            match report {
                Some(r) => {
                    let mut summary = Summary::report(&r, tool.name());
                    summary.note("Run on the Kytheos scanner with your organisation's credits.");
                    output::result(name, &r, summary)
                }
                None => output::error(
                    name,
                    "The scanner sent a report this version does not understand.",
                ),
            }
        }
        ScanOutcome::Running { id } => {
            let mut summary = Summary::default();
            summary.note(&format!(
                "{} is still running. Call scan_result with tool {} and this id to get the report.",
                tool.name(),
                tool.product()
            ));
            output::result(
                name,
                &json!({ "id": id, "status": "running", "tool": tool.product() }),
                summary,
            )
        }
        ScanOutcome::Failed(why) => output::error(name, &why),
    }
}

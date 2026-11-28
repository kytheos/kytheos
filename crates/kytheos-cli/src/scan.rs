//! Paid checks for signed in organisations (platform plan M4): `kytheos secrets-check`,
//! `dependency-check` and `config-check`.
//!
//! ```text
//! kytheos secrets-check                 (this folder, zipped here, respecting .gitignore)
//! kytheos secrets-check ./repo.zip
//! kytheos dependency-check package-lock.json
//! kytheos config-check infra/ --json --fail-on high --yes
//! ```
//!
//! 1. A folder is zipped on this computer first: files ignored by `.gitignore`, `.ignore`,
//!    `.kytheosignore` and git's own excludes are left out, as is `.git`; symbolic links are not
//!    followed. A zip is sent as it is; for the dependency and config checks one file is sent as
//!    it is, for the secrets check it is zipped. Uploads are capped at 25 MB and 20,000 files.
//! 2. The run's credit cost comes from the organisation's price list (`GET /v1/credits`) and is
//!    printed before anything is sent; runs of `CONFIRM_ABOVE` credits or more ask first
//!    (`--yes` in CI).
//! 3. The upload goes to `POST /v1/{tool}-check` with the sign in (`kytheos login` or
//!    `KYTHEOS_TOKEN`); the CLI polls `GET /v1/{tool}-check/{id}` until the report is ready and
//!    prints it, or the whole job with `--json`. `--fail-on` sets the exit code from the
//!    findings. A run that does not finish is refunded by the API.

use std::io::{IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::{Duration, Instant};

use kytheos_core::{Report, Severity};
use serde_json::Value;

use crate::auth::{self, Bearer, Fail, Upload};
use crate::credits::{confirm_cost, CONFIRM_ABOVE};
use crate::output::{self, exit_for, print_json, worst_severity};

/// Same cap as the API and the scanner.
pub const MAX_UPLOAD: usize = 25 * 1024 * 1024;
/// Most files put in one zip.
pub const MAX_FILES: usize = 20_000;
/// How often the job is polled, and for how long at most.
const POLL_EVERY: Duration = Duration::from_secs(3);
const POLL_FOR: Duration = Duration::from_secs(15 * 60);

/// One of the paid checks.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tool {
    Secrets,
    Dependency,
    Config,
}

impl Tool {
    /// The API path segment and the credit product id.
    pub fn product(self) -> &'static str {
        match self {
            Tool::Secrets => "secrets-check",
            Tool::Dependency => "dependency-check",
            Tool::Config => "config-check",
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Tool::Secrets => "secrets check",
            Tool::Dependency => "dependency check",
            Tool::Config => "config check",
        }
    }

    fn zip_only(self) -> bool {
        matches!(self, Tool::Secrets)
    }

    /// List price in credits, used only when the organisation's price list cannot be read
    /// (apps/console/src/lib/credits.ts, a proposal until prices are published).
    fn list_price(self) -> i64 {
        1
    }
}

/// What will be uploaded.
#[derive(Debug)]
pub struct Package {
    pub bytes: Vec<u8>,
    pub filename: String,
    pub content_type: &'static str,
    /// Files in the zip (1 for a single file sent as it is).
    pub files: usize,
    /// True when this computer built the zip.
    pub zipped_here: bool,
}

fn bad(msg: impl Into<String>) -> Fail {
    Fail::new(output::EXIT_BAD_INPUT, msg)
}

fn is_zip(bytes: &[u8]) -> bool {
    bytes.len() >= 22 && bytes.starts_with(b"PK")
}

fn mb(n: usize) -> String {
    format!("{:.1} MB", n as f64 / (1024.0 * 1024.0))
}

fn read_file_capped(path: &Path) -> Result<Vec<u8>, Fail> {
    let f = std::fs::File::open(path)
        .map_err(|e| bad(format!("Could not read {}: {e}", path.display())))?;
    let mut bytes = Vec::new();
    f.take(MAX_UPLOAD as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| bad(format!("Could not read {}: {e}", path.display())))?;
    if bytes.len() > MAX_UPLOAD {
        return Err(bad(format!(
            "{} is larger than 25 MB, the most one scan takes.",
            path.display()
        )));
    }
    Ok(bytes)
}

fn file_name(path: &Path) -> String {
    path.file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "upload".into())
}

/// Every file under `dir` that git would keep, in a stable order, as (path in the zip, path).
pub fn collect(dir: &Path) -> Result<Vec<(String, PathBuf)>, Fail> {
    let walk = ignore::WalkBuilder::new(dir)
        .hidden(false) // .env and other dot files are exactly where secrets hide
        .git_ignore(true)
        .git_global(true)
        .git_exclude(true)
        .ignore(true)
        .require_git(false)
        .follow_links(false)
        .add_custom_ignore_filename(".kytheosignore")
        .filter_entry(|e| e.file_name() != ".git")
        .sort_by_file_path(|a, b| a.cmp(b))
        .build();
    let mut out = Vec::new();
    for entry in walk {
        let entry = entry.map_err(|e| bad(format!("Could not read the folder: {e}")))?;
        if !entry.file_type().is_some_and(|t| t.is_file()) {
            continue;
        }
        let rel = entry
            .path()
            .strip_prefix(dir)
            .unwrap_or(entry.path())
            .to_string_lossy()
            .replace('\\', "/");
        out.push((rel, entry.path().to_path_buf()));
        if out.len() > MAX_FILES {
            return Err(bad(format!(
                "{} holds more than {MAX_FILES} files. Point the check at a smaller folder, or list paths to skip in .kytheosignore.",
                dir.display()
            )));
        }
    }
    if out.is_empty() {
        return Err(bad(format!(
            "{} has no files to check (after .gitignore).",
            dir.display()
        )));
    }
    Ok(out)
}

/// Zip these files (deflate), stopping as soon as the zip would pass 25 MB.
pub fn zip_files(files: &[(String, PathBuf)]) -> Result<Vec<u8>, Fail> {
    use zip::write::SimpleFileOptions;
    let mut w = zip::ZipWriter::new(std::io::Cursor::new(Vec::new()));
    let opts = SimpleFileOptions::default()
        .compression_method(zip::CompressionMethod::Deflated)
        .unix_permissions(0o644);
    let too_big = || {
        bad("The folder zips to more than 25 MB, the most one scan takes. List large or generated folders in .gitignore or .kytheosignore.")
    };
    let mut total_in: u64 = 0;
    for (name, path) in files {
        let bytes = std::fs::read(path)
            .map_err(|e| bad(format!("Could not read {}: {e}", path.display())))?;
        total_in += bytes.len() as u64;
        // Even incompressible input cannot grow much; refuse early on huge folders.
        if total_in > 4 * MAX_UPLOAD as u64 {
            return Err(too_big());
        }
        w.start_file(name.as_str(), opts).map_err(|e| {
            Fail::new(
                output::EXIT_INTERNAL,
                format!("Could not build the zip: {e}"),
            )
        })?;
        w.write_all(&bytes).map_err(|e| {
            Fail::new(
                output::EXIT_INTERNAL,
                format!("Could not build the zip: {e}"),
            )
        })?;
        if w.get_ref().is_some_and(|c| c.get_ref().len() > MAX_UPLOAD) {
            return Err(too_big());
        }
    }
    let out = w
        .finish()
        .map_err(|e| {
            Fail::new(
                output::EXIT_INTERNAL,
                format!("Could not build the zip: {e}"),
            )
        })?
        .into_inner();
    if out.len() > MAX_UPLOAD {
        return Err(too_big());
    }
    Ok(out)
}

/// Turn the path given on the command line into what is uploaded.
pub fn package(tool: Tool, path: &Path) -> Result<Package, Fail> {
    let meta = std::fs::symlink_metadata(path)
        .map_err(|e| bad(format!("Could not read {}: {e}", path.display())))?;
    if meta.is_dir() {
        let files = collect(path)?;
        let bytes = zip_files(&files)?;
        let base = std::fs::canonicalize(path)
            .ok()
            .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
            .unwrap_or_else(|| "folder".into());
        return Ok(Package {
            bytes,
            filename: format!("{base}.zip"),
            content_type: "application/zip",
            files: files.len(),
            zipped_here: true,
        });
    }
    if !meta.is_file() {
        return Err(bad(format!(
            "{} is not a file or a folder (symbolic links are not followed).",
            path.display()
        )));
    }
    let bytes = read_file_capped(path)?;
    if bytes.is_empty() {
        return Err(bad(format!("{} is empty.", path.display())));
    }
    let name = file_name(path);
    if is_zip(&bytes) {
        return Ok(Package {
            bytes,
            filename: name,
            content_type: "application/zip",
            files: 0,
            zipped_here: false,
        });
    }
    if tool.zip_only() {
        let bytes = zip_files(&[(name.clone(), path.to_path_buf())])?;
        return Ok(Package {
            bytes,
            filename: format!("{name}.zip"),
            content_type: "application/zip",
            files: 1,
            zipped_here: true,
        });
    }
    Ok(Package {
        bytes,
        filename: name,
        content_type: "application/octet-stream",
        files: 1,
        zipped_here: false,
    })
}

/// The cost and what is available, from `GET /v1/credits`.
fn cost_from(info: &Value, tool: Tool) -> Option<i64> {
    info.get("prices")?
        .as_array()?
        .iter()
        .find(|p| p.get("product").and_then(Value::as_str) == Some(tool.product()))?
        .get("credits")?
        .as_i64()
}

pub struct RunOptions {
    pub json: bool,
    pub fail_on: Option<Severity>,
    pub yes: bool,
}

/// `kytheos secrets-check | dependency-check | config-check`.
pub async fn run(tool: Tool, path: Option<String>, opts: RunOptions) -> ExitCode {
    match run_inner(tool, path, &opts).await {
        Ok(code) => code,
        Err(f) => f.exit(),
    }
}

async fn run_inner(tool: Tool, path: Option<String>, opts: &RunOptions) -> Result<ExitCode, Fail> {
    let Some(source) = auth::signed_in()? else {
        return Err(bad(format!(
            "The {} is a paid check for signed in organisations. Run kytheos login, or set KYTHEOS_TOKEN in CI.",
            tool.name()
        )));
    };
    let path = PathBuf::from(path.unwrap_or_else(|| ".".into()));
    let pkg = package(tool, &path)?;
    if pkg.zipped_here {
        eprintln!(
            "Zipped {} {} from {} ({}), leaving out what .gitignore ignores.",
            pkg.files,
            if pkg.files == 1 { "file" } else { "files" },
            path.display(),
            mb(pkg.bytes.len())
        );
    }

    let api = auth::api_url()?;
    let http = auth::client()?;
    let mut bearer = Bearer::new(source);
    let (cost, available) =
        match auth::api_get(&http, &mut bearer, &format!("{api}/v1/credits")).await {
            Ok(info) => (
                cost_from(&info, tool).unwrap_or_else(|| tool.list_price()),
                info.get("spendable").and_then(Value::as_i64),
            ),
            Err(f) if f.code == output::EXIT_BAD_INPUT => return Err(f),
            Err(_) => (tool.list_price(), None),
        };
    let interactive = std::io::stdin().is_terminal() && std::io::stderr().is_terminal();
    confirm_cost(
        tool.name(),
        cost,
        CONFIRM_ABOVE,
        opts.yes,
        interactive,
        &mut std::io::stdin().lock(),
        &mut std::io::stderr(),
    )?;
    if let Some(a) = available {
        eprintln!(
            "Your organisation has {a} {} available.",
            if a == 1 { "credit" } else { "credits" }
        );
    }

    let upload = Upload {
        bytes: pkg.bytes,
        content_type: pkg.content_type,
        filename: pkg.filename,
    };
    let id = start_job(&http, &mut bearer, &api, tool, &upload).await?;
    eprintln!("Uploaded. Waiting for the scanner (job {id})...");

    match wait_job(&http, &mut bearer, &api, tool, &id, POLL_FOR, true).await? {
        Some(job) => finish(tool, &job, opts),
        None => Err(Fail::new(
            output::EXIT_INTERNAL,
            format!(
                "The scan is still running after 15 minutes. Its report stays at {api}/v1/{}/{id} for a day.",
                tool.product()
            ),
        )),
    }
}

/// Upload and return the scanner job id.
pub async fn start_job(
    http: &reqwest::Client,
    bearer: &mut Bearer,
    api: &str,
    tool: Tool,
    upload: &Upload,
) -> Result<String, Fail> {
    let created = auth::api_send(
        http,
        bearer,
        &format!("{api}/v1/{}", tool.product()),
        Some(upload),
    )
    .await?;
    created
        .get("id")
        .and_then(Value::as_str)
        .filter(|id| id.len() == 32 && id.chars().all(|c| c.is_ascii_hexdigit()))
        .map(str::to_string)
        .ok_or_else(|| {
            Fail::new(
                output::EXIT_INTERNAL,
                "The Kytheos API sent an answer this version of kytheos does not understand.",
            )
        })
}

/// Poll the job until it is done or failed (`Some(job)`), or `max` has passed (`None`).
pub async fn wait_job(
    http: &reqwest::Client,
    bearer: &mut Bearer,
    api: &str,
    tool: Tool,
    id: &str,
    max: Duration,
    progress: bool,
) -> Result<Option<Value>, Fail> {
    let deadline = Instant::now() + max;
    let mut last = String::new();
    loop {
        tokio::time::sleep(poll_interval()).await;
        let job = auth::api_get(http, bearer, &format!("{api}/v1/{}/{id}", tool.product())).await?;
        let status = job
            .get("status")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if status == "done" || status == "failed" {
            return Ok(Some(job));
        }
        if progress && status != last {
            eprintln!(
                "{}",
                if status == "running" {
                    "The scan is running."
                } else {
                    "Queued."
                }
            );
            last = status;
        }
        if Instant::now() >= deadline {
            return Ok(None);
        }
    }
}

/// `KYTHEOS_POLL_MS` shortens the wait in tests; otherwise every 3 seconds.
fn poll_interval() -> Duration {
    std::env::var("KYTHEOS_POLL_MS")
        .ok()
        .and_then(|v| v.parse::<u64>().ok())
        .map(|ms| Duration::from_millis(ms.clamp(10, 60_000)))
        .unwrap_or(POLL_EVERY)
}

fn finish(tool: Tool, job: &Value, opts: &RunOptions) -> Result<ExitCode, Fail> {
    if job.get("status").and_then(Value::as_str) == Some("failed") {
        if opts.json {
            let _ = print_json(job);
        }
        let why = job
            .get("error")
            .and_then(Value::as_str)
            .unwrap_or("The scan did not finish.");
        return Err(Fail::new(
            output::EXIT_INTERNAL,
            format!("{why} Its credits are refunded."),
        ));
    }
    let report: Report = job
        .get("report")
        .cloned()
        .and_then(|r| serde_json::from_value(r).ok())
        .ok_or_else(|| {
            Fail::new(
                output::EXIT_INTERNAL,
                "The scanner sent a report this version of kytheos does not understand. Update kytheos, or add --json.",
            )
        })?;
    if opts.json {
        if let Err(code) = print_json(job) {
            return Ok(code);
        }
    } else {
        crate::print_report(&report);
        eprintln!(
            "Scanned on the Kytheos scanner with your organisation's credits ({}). The upload is deleted when the scan ends.",
            tool.name()
        );
    }
    Ok(exit_for(worst_severity(&report.checks), opts.fail_on))
}

#[cfg(test)]
#[allow(clippy::unwrap_used, clippy::expect_used)]
mod tests {
    use super::*;
    use std::io::Read;

    fn tmp() -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "kytheos-scan-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn names(zip: &[u8]) -> Vec<String> {
        let mut a = zip::ZipArchive::new(std::io::Cursor::new(zip)).unwrap();
        (0..a.len())
            .map(|i| a.by_index(i).unwrap().name().unwrap().to_string())
            .collect()
    }

    #[test]
    fn zips_a_folder_respecting_gitignore_and_keeping_dot_files() {
        let d = tmp();
        std::fs::write(d.join(".gitignore"), "node_modules/\n*.log\n").unwrap();
        std::fs::write(d.join(".kytheosignore"), "fixtures/\n").unwrap();
        std::fs::write(d.join(".env"), "TOKEN=x\n").unwrap();
        std::fs::write(d.join("app.js"), "console.log(1)\n").unwrap();
        std::fs::write(d.join("debug.log"), "noise").unwrap();
        for sub in ["node_modules/pkg", "src", ".git", "fixtures"] {
            std::fs::create_dir_all(d.join(sub)).unwrap();
        }
        std::fs::write(d.join("node_modules/pkg/index.js"), "x").unwrap();
        std::fs::write(d.join("src/main.rs"), "fn main() {}").unwrap();
        std::fs::write(d.join(".git/config"), "[core]").unwrap();
        std::fs::write(d.join("fixtures/big.bin"), "x").unwrap();
        let pkg = package(Tool::Secrets, &d).unwrap();
        assert!(pkg.zipped_here);
        assert_eq!(pkg.content_type, "application/zip");
        assert!(pkg.filename.ends_with(".zip"));
        assert_eq!(
            names(&pkg.bytes),
            vec![
                ".env",
                ".gitignore",
                ".kytheosignore",
                "app.js",
                "src/main.rs"
            ]
        );
        let mut a = zip::ZipArchive::new(std::io::Cursor::new(&pkg.bytes)).unwrap();
        let mut text = String::new();
        a.by_name("app.js")
            .unwrap()
            .read_to_string(&mut text)
            .unwrap();
        assert_eq!(text, "console.log(1)\n");
    }

    #[test]
    fn sends_zips_and_single_files_as_they_are_except_for_secrets() {
        let d = tmp();
        let lock = d.join("package-lock.json");
        std::fs::write(&lock, "{\"lockfileVersion\":3}").unwrap();
        let p = package(Tool::Dependency, &lock).unwrap();
        assert_eq!(
            (p.content_type, p.filename.as_str(), p.zipped_here),
            ("application/octet-stream", "package-lock.json", false)
        );
        let s = package(Tool::Secrets, &lock).unwrap();
        assert_eq!(names(&s.bytes), vec!["package-lock.json"]);
        let z = d.join("repo.zip");
        std::fs::write(&z, &s.bytes).unwrap();
        let again = package(Tool::Config, &z).unwrap();
        assert_eq!(again.bytes, s.bytes);
        assert!(!again.zipped_here);
    }

    #[test]
    fn refuses_empty_missing_and_oversized_input() {
        let d = tmp();
        assert!(package(Tool::Secrets, &d)
            .unwrap_err()
            .message
            .contains("no files"));
        assert!(package(Tool::Secrets, &d.join("nope")).is_err());
        std::fs::write(d.join("empty.txt"), "").unwrap();
        assert!(package(Tool::Config, &d.join("empty.txt"))
            .unwrap_err()
            .message
            .contains("empty"));
        // Random bytes do not compress: a folder over the cap is refused.
        let mut seed: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut noise = vec![0u8; MAX_UPLOAD + 1024];
        for b in noise.iter_mut() {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            *b = seed as u8;
        }
        let big = tmp();
        std::fs::write(big.join("noise.bin"), &noise).unwrap();
        assert!(package(Tool::Secrets, &big)
            .unwrap_err()
            .message
            .contains("25 MB"));
        assert!(package(Tool::Dependency, &big.join("noise.bin"))
            .unwrap_err()
            .message
            .contains("25 MB"));
    }

    #[test]
    fn reads_the_cost_from_the_price_list() {
        let info = serde_json::json!({"prices": [
            {"product": "secrets-check", "credits": 1},
            {"product": "config-check", "credits": 3}
        ]});
        assert_eq!(cost_from(&info, Tool::Config), Some(3));
        assert_eq!(cost_from(&info, Tool::Dependency), None);
        assert_eq!(Tool::Dependency.product(), "dependency-check");
    }
}

//! `kytheos mcp`: the Kytheos MCP server on standard input and output.
//!
//! One JSON-RPC message per line in, one per line out (MCP stdio transport). Nothing but
//! MCP messages is written to standard output; the single start line goes to standard
//! error. Requests are answered one at a time. Inputs are never logged or stored.
//!
//! The offline tools (prompt_check, mcp_config_check) never touch the network. The network
//! tools use the same DNS over HTTPS resolver and HTTP client as the other commands.
//! `--offline` leaves the network tools out of the list entirely.

use std::cell::RefCell;
use std::io::{BufRead, Write};
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use kytheos_core::net::Http;
use kytheos_doh::DohResolver;
use kytheos_mcp::{handle_bytes, Config, Host, RpcError, MAX_MESSAGE_BYTES};

use crate::{NativeHttp, MAX_BOOTSTRAP_BODY};

/// Lookalike candidates per page locally: up to 90 DNS lookups.
const LOOKALIKE_PAGE_SIZE: usize = 30;

struct CliHost {
    dns: DohResolver<NativeHttp>,
    web: NativeHttp,
    /// Loaded on the first Guardian call, then kept for the life of the process.
    rdap: RefCell<Option<Option<kytheos_guardian::Bootstrap>>>,
}

impl Host for CliHost {
    type Dns = DohResolver<NativeHttp>;
    type Web = NativeHttp;

    fn dns(&self) -> &Self::Dns {
        &self.dns
    }

    fn web(&self) -> &Self::Web {
        &self.web
    }

    async fn rdap(&self) -> Option<kytheos_guardian::Bootstrap> {
        if let Some(cached) = self.rdap.borrow().as_ref() {
            return cached.clone();
        }
        let loaded = match NativeHttp::with_cap(MAX_BOOTSTRAP_BODY) {
            Ok(big) => match big.get(kytheos_guardian::rdap::BOOTSTRAP_URL, &[]).await {
                Ok(r) if r.status == 200 => kytheos_guardian::Bootstrap::parse(&r.body).ok(),
                _ => None,
            },
            Err(_) => None,
        };
        // Only a successful load is kept, so a network blip does not last all session.
        if loaded.is_some() {
            *self.rdap.borrow_mut() = Some(loaded.clone());
        }
        loaded
    }

    fn now_unix(&self) -> i64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or_default()
    }

    fn lookalike_page_size(&self) -> usize {
        LOOKALIKE_PAGE_SIZE
    }
}

/// Read one line of at most `cap` bytes. `Ok(None)` at end of input; `Some(Err(()))` when
/// the line was longer than the cap (the rest of it is skipped).
fn read_message(r: &mut impl BufRead, cap: usize) -> std::io::Result<Option<Result<Vec<u8>, ()>>> {
    let mut buf = Vec::new();
    let mut too_long = false;
    let mut read_any = false;
    loop {
        let available = r.fill_buf()?;
        if available.is_empty() {
            if !read_any {
                return Ok(None);
            }
            break;
        }
        read_any = true;
        let newline = available.iter().position(|b| *b == b'\n');
        let chunk = &available[..newline.unwrap_or(available.len())];
        if !too_long {
            if buf.len() + chunk.len() > cap {
                too_long = true;
                buf = Vec::new();
            } else {
                buf.extend_from_slice(chunk);
            }
        }
        let used = newline.map_or(available.len(), |i| i + 1);
        r.consume(used);
        if newline.is_some() {
            break;
        }
    }
    Ok(Some(if too_long { Err(()) } else { Ok(buf) }))
}

fn write_line(out: &mut impl Write, line: &str) -> std::io::Result<()> {
    out.write_all(line.as_bytes())?;
    out.write_all(b"\n")?;
    out.flush()
}

pub async fn serve(offline: bool) -> ExitCode {
    let version = env!("CARGO_PKG_VERSION");
    let config = if offline {
        Config::offline(version)
    } else {
        Config::all(version)
    };
    let (web, doh_client) = match (NativeHttp::new(), NativeHttp::new()) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(e), _) | (_, Err(e)) => {
            eprintln!("Could not start the HTTP client: {e}");
            return ExitCode::FAILURE;
        }
    };
    let host = CliHost {
        dns: DohResolver::new(doh_client),
        web,
        rdap: RefCell::new(None),
    };
    eprintln!(
        "Kytheos MCP server {version} on stdio, {} tools{}.",
        config.tools.len(),
        if offline {
            ", offline: nothing leaves this computer"
        } else {
            ""
        }
    );
    let stdin = std::io::stdin();
    let mut input = stdin.lock();
    let mut out = std::io::stdout().lock();
    loop {
        let line = match read_message(&mut input, MAX_MESSAGE_BYTES) {
            Ok(None) => return ExitCode::SUCCESS,
            Ok(Some(l)) => l,
            Err(e) => {
                eprintln!("Could not read standard input: {e}");
                return ExitCode::FAILURE;
            }
        };
        let reply = match line {
            Ok(bytes) if bytes.iter().all(u8::is_ascii_whitespace) => continue,
            Ok(bytes) => handle_bytes(&config, &host, &bytes).await.map(|r| r.to_line()),
            Err(()) => Some(
                serde_json::json!({
                    "jsonrpc": "2.0",
                    "error": RpcError::new(kytheos_mcp::code::INVALID_REQUEST, "Message too large.", 413)
                        .to_response(None)["error"],
                })
                .to_string(),
            ),
        };
        if let Some(line) = reply {
            if write_line(&mut out, &line).is_err() {
                // The client closed our output: shut down.
                return ExitCode::SUCCESS;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::read_message;

    #[test]
    fn reads_lines_and_skips_long_ones() {
        let mut input: &[u8] = b"{\"a\":1}\n0123456789ABCDEF\nlast";
        assert_eq!(
            read_message(&mut input, 8).ok().flatten(),
            Some(Ok(b"{\"a\":1}".to_vec()))
        );
        assert_eq!(read_message(&mut input, 8).ok().flatten(), Some(Err(())));
        assert_eq!(
            read_message(&mut input, 8).ok().flatten(),
            Some(Ok(b"last".to_vec()))
        );
        assert_eq!(read_message(&mut input, 8).ok().flatten(), None);
    }
}

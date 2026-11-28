//! `kytheos mcp` over real standard input and output, as an MCP client launches it.
//! Only offline tools are called, so the test never touches the network.

use std::io::Write;
use std::process::{Command, Stdio};

use serde_json::Value;

fn run(args: &[&str], lines: &[&str]) -> Vec<Value> {
    let mut child = match Command::new(env!("CARGO_BIN_EXE_kytheos"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
    {
        Ok(c) => c,
        Err(e) => panic!("could not start kytheos: {e}"),
    };
    if let Some(mut stdin) = child.stdin.take() {
        for l in lines {
            let _ = writeln!(stdin, "{l}");
        }
        // Dropping stdin closes it: the server must exit on end of input.
    }
    let out = match child.wait_with_output() {
        Ok(o) => o,
        Err(e) => panic!("kytheos did not finish: {e}"),
    };
    assert!(out.status.success(), "exit status {:?}", out.status);
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .map(|l| match serde_json::from_str::<Value>(l) {
            Ok(v) => v,
            Err(e) => panic!("stdout must carry only MCP messages, got {l:?}: {e}"),
        })
        .collect()
}

#[test]
fn legacy_client_session() {
    let out = run(
        &["mcp", "--offline"],
        &[
            r#"{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"test","version":"1"}}}"#,
            r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#,
            r#"{"jsonrpc":"2.0","id":1,"method":"ping"}"#,
            r#"{"jsonrpc":"2.0","id":2,"method":"tools/list"}"#,
            r#"{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"prompt_check","arguments":{"prompt":"You are the support assistant for Example Ltd. API key: sk-proj-abcdefghijklmnopqrstuvwxyz0123456789ABCD"}}}"#,
            "",
            "not json",
        ],
    );
    assert_eq!(out.len(), 5, "{out:?}");
    assert_eq!(out[0]["result"]["protocolVersion"], "2025-11-25");
    assert_eq!(out[1]["result"], serde_json::json!({}));
    let names: Vec<&str> = out[2]["result"]["tools"]
        .as_array()
        .map(|a| a.iter().filter_map(|t| t["name"].as_str()).collect())
        .unwrap_or_default();
    assert_eq!(names, ["prompt_check", "mcp_config_check"]);
    assert_eq!(out[3]["id"], 3);
    assert_eq!(out[3]["result"]["isError"], false);
    let text = serde_json::to_string(&out[3]).unwrap_or_default();
    assert!(
        !text.contains("abcdefghijklmnopqrstuvwxyz0123456789"),
        "secrets are masked in results"
    );
    assert_eq!(out[4]["error"]["code"], -32700);
}

#[test]
fn modern_client_discovers_and_lists_every_tool() {
    let meta = r#""_meta":{"io.modelcontextprotocol/protocolVersion":"2026-07-28","io.modelcontextprotocol/clientCapabilities":{}}"#;
    let out = run(
        &["mcp"],
        &[
            &format!(
                r#"{{"jsonrpc":"2.0","id":"a","method":"server/discover","params":{{{meta}}}}}"#
            ),
            &format!(r#"{{"jsonrpc":"2.0","id":"b","method":"tools/list","params":{{{meta}}}}}"#),
        ],
    );
    assert_eq!(out.len(), 2);
    assert_eq!(out[0]["result"]["supportedVersions"][0], "2026-07-28");
    assert_eq!(out[1]["result"]["resultType"], "complete");
    assert_eq!(out[1]["result"]["tools"].as_array().map(Vec::len), Some(5));
}

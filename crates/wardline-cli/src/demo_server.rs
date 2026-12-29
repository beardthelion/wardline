//! `wardline demo-server`: a tiny, side-effect-free stdio MCP server for demos and tests.
//!
//! Tools: `echo` (returns its text), `fetch` (reports the URL it *would* fetch; performs no
//! network I/O), `delete_repo` (pretends to delete; a stand-in for a destructive tool), `sleep`
//! (waits up to 10s; for exercising timeouts and concurrency).

use std::io::{BufRead, Write};

use serde_json::{json, Value};

fn tools() -> Value {
    json!([
        {
            "name": "echo",
            "description": "Echo the given text back.",
            "inputSchema": { "type": "object", "properties": { "text": { "type": "string" } }, "required": ["text"] }
        },
        {
            "name": "fetch",
            "description": "Pretend to fetch a URL (demo only: no network access).",
            "inputSchema": { "type": "object", "properties": { "url": { "type": "string" } }, "required": ["url"] }
        },
        {
            "name": "delete_repo",
            "description": "Pretend to delete a repository (demo destructive tool).",
            "inputSchema": { "type": "object", "properties": { "repo": { "type": "string" } }, "required": ["repo"] }
        },
        {
            "name": "sleep",
            "description": "Wait for `ms` milliseconds (at most 10000), then return.",
            "inputSchema": { "type": "object", "properties": { "ms": { "type": "integer" } }, "required": ["ms"] }
        }
    ])
}

fn text_result(text: String) -> Value {
    json!({ "content": [{ "type": "text", "text": text }], "isError": false })
}

pub fn handle(req: &Value) -> Option<Value> {
    let id = req.get("id")?.clone();
    let method = req.get("method").and_then(Value::as_str).unwrap_or("");
    let params = req.get("params").cloned().unwrap_or(json!({}));
    let result = match method {
        "initialize" => Ok(json!({
            "protocolVersion": params.get("protocolVersion").cloned().unwrap_or(json!("2025-06-18")),
            "capabilities": { "tools": { "listChanged": false } },
            "serverInfo": { "name": "wardline-demo", "version": env!("CARGO_PKG_VERSION") },
        })),
        "ping" => Ok(json!({})),
        "tools/list" => Ok(json!({ "tools": tools() })),
        "tools/call" => {
            let args = params.get("arguments").cloned().unwrap_or(json!({}));
            let s = |k: &str| args.get(k).and_then(Value::as_str).unwrap_or("").to_string();
            match params.get("name").and_then(Value::as_str).unwrap_or("") {
                "echo" => Ok(text_result(s("text"))),
                "fetch" => Ok(text_result(format!("demo: would fetch {}", s("url")))),
                "delete_repo" => Ok(text_result(format!("demo: pretended to delete {}", s("repo")))),
                "sleep" => {
                    let ms = args.get("ms").and_then(Value::as_u64).unwrap_or(0).min(10_000);
                    std::thread::sleep(std::time::Duration::from_millis(ms));
                    Ok(text_result(format!("slept {ms}ms")))
                }
                other => Err((-32602, format!("unknown tool '{other}'"))),
            }
        }
        other => Err((-32601, format!("method not found: {other}"))),
    };
    Some(match result {
        Ok(r) => json!({ "jsonrpc": "2.0", "id": id, "result": r }),
        Err((code, message)) => json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } }),
    })
}

pub fn run() -> Result<(), String> {
    let stdin = std::io::stdin();
    let mut stdout = std::io::stdout();
    for line in stdin.lock().lines() {
        let line = line.map_err(|e| e.to_string())?;
        if line.trim().is_empty() {
            continue;
        }
        let resp = match serde_json::from_str::<Value>(&line) {
            Ok(req) => handle(&req),
            Err(e) => Some(json!({ "jsonrpc": "2.0", "id": null, "error": { "code": -32700, "message": e.to_string() } })),
        };
        if let Some(r) = resp {
            writeln!(stdout, "{r}").map_err(|e| e.to_string())?;
            stdout.flush().map_err(|e| e.to_string())?;
        }
    }
    Ok(())
}

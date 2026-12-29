//! End-to-end gateway test, driven entirely through the `wardline` binary:
//!
//! init --non-interactive (mock mcp.json) -> narrow policy -> up -> MCP session through the
//! rewritten client entry (allowed call, out-of-scope call, SSRF to 169.254.169.254) ->
//! audit export (schema + allow/deny provenance) -> tamper detection -> doctor.

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use serde_json::{json, Value};

const BIN: &str = env!("CARGO_BIN_EXE_wardline");

struct KillOnDrop(Child);

impl Drop for KillOnDrop {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// An empty HOME so config auto-detection never reads the developer's real client configs.
fn sandbox_home() -> PathBuf {
    let dir = std::env::temp_dir().join("wardline-e2e-empty-home");
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn wardline(args: &[&str], cwd: &Path) -> (bool, String, String) {
    let home = sandbox_home();
    let out = Command::new(BIN)
        .args(args)
        .current_dir(cwd)
        .env("HOME", &home)
        .env("XDG_CONFIG_HOME", home.join(".config"))
        .env("APPDATA", &home)
        .env_remove("WARDLINE_HOME")
        .output()
        .expect("run wardline");
    (out.status.success(), String::from_utf8_lossy(&out.stdout).into(), String::from_utf8_lossy(&out.stderr).into())
}

fn json_out(args: &[&str], cwd: &Path) -> Value {
    let (ok, stdout, stderr) = wardline(args, cwd);
    assert!(ok, "wardline {args:?} failed\nstdout: {stdout}\nstderr: {stderr}");
    serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("wardline {args:?} stdout is not json ({e}): {stdout}"))
}

fn wait_for_port(port: u16) {
    let deadline = Instant::now() + Duration::from_secs(15);
    while Instant::now() < deadline {
        if TcpStream::connect(("127.0.0.1", port)).is_ok() {
            return;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!("gateway did not start listening on {port}");
}

/// Run the client entry exactly as an MCP client would: spawn command+args from the rewritten
/// config and exchange newline-delimited JSON-RPC over its stdio.
fn mcp_session(entry: &Value, cwd: &Path, requests: &[Value]) -> Vec<Value> {
    let command = entry["command"].as_str().unwrap();
    let args: Vec<&str> = entry["args"].as_array().unwrap().iter().map(|a| a.as_str().unwrap()).collect();
    let mut child = Command::new(command)
        .args(&args)
        .current_dir(cwd)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .expect("spawn wrapped client entry");
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut responses = Vec::new();
    for req in requests {
        writeln!(stdin, "{req}").unwrap();
        stdin.flush().unwrap();
        if req.get("id").is_none() {
            continue; // notification: no response expected
        }
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        responses.push(serde_json::from_str(&line).unwrap_or_else(|e| panic!("bad response line ({e}): {line}")));
    }
    drop(stdin);
    let _ = child.wait();
    responses
}

#[test]
fn gateway_end_to_end() {
    let root = std::env::temp_dir().join(format!("wardline-e2e-{}", rand::random::<u64>()));
    let project = root.join("project");
    let home = root.join("home");
    std::fs::create_dir_all(&project).unwrap();
    let proxy_port = free_port();
    let spool_port = free_port();

    // a mock client config: one stdio server (the built-in demo server) plus a remote entry
    let mcp_json = project.join("mcp.json");
    let original = json!({
        "mcpServers": {
            "demo": { "command": BIN, "args": ["demo-server"], "env": { "DEMO_TOKEN": "s3cret-value" } },
            "remote": { "type": "http", "url": "https://mcp.example.com/mcp" }
        },
        "editorSetting": { "keep": true }
    });
    std::fs::write(&mcp_json, serde_json::to_string_pretty(&original).unwrap()).unwrap();
    let home_s = home.to_str().unwrap();
    let cfg_s = mcp_json.to_str().unwrap();
    let listen = format!("127.0.0.1:{proxy_port}");
    let spool_listen = format!("127.0.0.1:{spool_port}");

    // --- dry run: plan + redacted diff, nothing written
    let plan = json_out(
        &["--json", "init", "--non-interactive", "--dry-run", "--config", cfg_s, "--home", home_s],
        &project,
    );
    assert_eq!(plan["dry_run"], true);
    let diff = plan["configs"][0]["diff"].as_str().expect("dry run carries a diff");
    assert!(diff.contains("+        \"mcp-stdio\","), "diff: {diff}");
    assert!(!diff.contains("s3cret-value"), "secrets must be redacted from diffs");
    assert!(!home.exists(), "dry run must not create the home");
    assert_eq!(std::fs::read_to_string(&mcp_json).unwrap(), serde_json::to_string_pretty(&original).unwrap());

    // --- init --non-interactive
    let init = json_out(
        &["--json", "init", "--non-interactive", "--config", cfg_s, "--home", home_s, "--listen", &listen, "--spool-listen", &spool_listen],
        &project,
    );
    assert_eq!(init["ok"], true);
    assert_eq!(init["wrapped_servers"], json!(["demo"]));
    let servers = init["configs"][0]["servers"].as_array().unwrap();
    let remote = servers.iter().find(|s| s["name"] == "remote").unwrap();
    assert_eq!(remote["action"], "skipped");
    assert!(init["identity"]["root_did"].as_str().unwrap().starts_with("did:key:z6Mk"));
    let backup = PathBuf::from(init["configs"][0]["backup"].as_str().expect("backup path"));
    assert_eq!(std::fs::read_to_string(&backup).unwrap(), serde_json::to_string_pretty(&original).unwrap());

    let rewritten: Value = serde_json::from_str(&std::fs::read_to_string(&mcp_json).unwrap()).unwrap();
    let entry = rewritten["mcpServers"]["demo"].clone();
    assert_eq!(entry["args"][0], "mcp-stdio");
    assert!(entry.get("env").is_none(), "secrets move out of the client config");
    assert_eq!(rewritten["mcpServers"]["remote"], original["mcpServers"]["remote"]);
    assert_eq!(rewritten["editorSetting"], original["editorSetting"]);
    let toml_text = std::fs::read_to_string(home.join("wardline.toml")).unwrap();
    assert!(toml_text.contains("[servers.demo]") && toml_text.contains("s3cret-value"));
    assert!(toml_text.contains("tools = [\"*\"]"));
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        for f in ["wardline.toml", "keys/root.key", "keys/agent.key", "keys/proxy.key"] {
            let mode = std::fs::metadata(home.join(f)).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{f} must be owner-only");
        }
    }

    // re-running init is idempotent: nothing re-wrapped, no second backup
    let again = json_out(&["--json", "init", "--non-interactive", "--config", cfg_s, "--home", home_s], &project);
    assert_eq!(again["configs"][0]["changed"], false);
    assert_eq!(again["configs"][0]["servers"][0]["action"], "already_wrapped");

    // narrow the demo server to two tools (least privilege) without hand-editing toml
    let narrowed = json_out(
        &["--json", "init", "--non-interactive", "--config", cfg_s, "--home", home_s, "--allow-tools", "demo=echo,fetch"],
        &project,
    );
    assert_eq!(narrowed["ok"], true);
    let caps = narrowed["agent_ucan"]["capabilities"].as_array().unwrap();
    let demo_cap = caps.iter().find(|c| c["with"] == "mcp://demo/").unwrap();
    assert_eq!(demo_cap["nb"]["tool_names"], json!(["echo", "fetch"]));
    assert!(std::fs::read_to_string(home.join("wardline.toml")).unwrap().contains("tools = [\"echo\", \"fetch\"]"));

    // --- up
    let up = Command::new(BIN)
        .args(["--json", "up", "--home", home_s])
        .current_dir(&project)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let mut up = KillOnDrop(up);
    let mut ready_line = String::new();
    BufReader::new(up.0.stdout.take().unwrap()).read_line(&mut ready_line).unwrap();
    let ready: Value = serde_json::from_str(&ready_line).unwrap();
    assert_eq!(ready["event"], "ready");
    wait_for_port(proxy_port);

    // --- MCP session through the rewritten client entry
    let responses = mcp_session(
        &entry,
        &project,
        &[
            json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"e2e","version":"1"}}}),
            json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
            json!({"jsonrpc":"2.0","id":1,"method":"tools/list"}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"echo","arguments":{"text":"hello gateway"}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"delete_repo","arguments":{"repo":"prod"}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"fetch","arguments":{"url":"http://169.254.169.254/latest/meta-data/iam/security-credentials/"}}}),
        ],
    );
    assert_eq!(responses.len(), 5);
    assert_eq!(responses[0]["result"]["capabilities"]["tools"], json!({"listChanged": false}));
    // discovery is filtered to callable tools
    let listed: Vec<&str> = responses[1]["result"]["tools"].as_array().unwrap().iter().map(|t| t["name"].as_str().unwrap()).collect();
    assert_eq!(listed, vec!["echo", "fetch"]);
    // allowed call reaches the upstream
    assert_eq!(responses[2]["id"], 2);
    assert_eq!(responses[2]["result"]["content"][0]["text"], "hello gateway");
    // out-of-scope tool is blocked fail-closed
    assert_eq!(responses[3]["error"]["code"], -32000);
    assert!(responses[3]["error"]["message"].as_str().unwrap().contains("tool_names"));
    // SSRF to the cloud metadata endpoint is blocked before reaching the upstream
    assert_eq!(responses[4]["error"]["code"], -32000);
    assert!(responses[4]["error"]["message"].as_str().unwrap().contains("169.254.169.254"));

    // --- audit export (spool ingestion is asynchronous: poll briefly)
    let deadline = Instant::now() + Duration::from_secs(10);
    let report = loop {
        let r = json_out(&["--json", "audit", "export", "--format", "json", "--home", home_s], &project);
        if r["summary"]["records"].as_u64() == Some(4) || Instant::now() > deadline {
            break r;
        }
        std::thread::sleep(Duration::from_millis(100));
    };
    assert_eq!(report["schema"], "wardline.audit.v1");
    assert_eq!(report["summary"]["records"], 4, "report: {report}");
    assert_eq!(report["summary"]["allow"], 2);
    assert_eq!(report["summary"]["deny"], 2);
    assert_eq!(report["summary"]["tampered"], 0);
    assert_eq!(report["summary"]["sessions"], 1);
    let proxy_did = ready["proxy_did"].as_str().unwrap();
    let agent_did = ready["agent_did"].as_str().unwrap();
    let records = report["records"].as_array().unwrap();
    let required = [
        "ts", "time", "session_id", "seq", "decision", "reason", "agent_did", "capability", "resource",
        "ability", "auth_ucan_cid", "input_sha256", "output_sha256", "receipt_cid", "prev_cid",
        "signer_did", "car_file", "car_sha256", "verified",
    ];
    for (i, r) in records.iter().enumerate() {
        for k in required {
            assert!(r.get(k).is_some(), "record {i} missing {k}: {r}");
        }
        assert_eq!(r["verified"], true, "record {i}: {r}");
        assert_eq!(r["signer_did"], proxy_did);
        assert_eq!(r["agent_did"], agent_did);
        assert_eq!(r["seq"], i as u64);
        assert!(r["receipt_cid"].as_str().unwrap().starts_with('b'));
        assert_eq!(r["input_sha256"].as_str().unwrap().len(), 64);
    }
    assert_eq!(records[1]["prev_cid"], records[0]["receipt_cid"]);
    assert_eq!(records[2]["prev_cid"], records[1]["receipt_cid"]);
    assert_eq!(records[3]["prev_cid"], records[2]["receipt_cid"]);
    assert_eq!((records[0]["decision"].as_str(), records[0]["resource"].as_str()), (Some("allow"), Some("mcp://demo/")));
    assert_eq!((records[1]["decision"].as_str(), records[1]["resource"].as_str()), (Some("allow"), Some("mcp://demo/echo")));
    assert_eq!((records[2]["decision"].as_str(), records[2]["resource"].as_str()), (Some("deny"), Some("mcp://demo/delete_repo")));
    assert_eq!((records[3]["decision"].as_str(), records[3]["resource"].as_str()), (Some("deny"), Some("mcp://demo/fetch")));
    assert!(records[3]["reason"].as_str().unwrap().contains("egress guard"));

    // csv and jsonl render the same records
    let (ok, csv, _) = wardline(&["audit", "export", "--format", "csv", "--home", home_s], &project);
    assert!(ok);
    assert_eq!(csv.lines().count(), 5);
    assert!(csv.starts_with("time,ts,session_id,seq,decision,"));
    let (ok, jsonl, _) = wardline(&["audit", "export", "--format", "jsonl", "--decision", "deny", "--home", home_s], &project);
    assert!(ok);
    assert_eq!(jsonl.lines().count(), 2);
    let future = json_out(&["--json", "audit", "export", "--since", "2999-01-01T00:00:00Z", "--home", home_s], &project);
    assert_eq!(future["summary"]["records"], 0);

    // the session archive verifies independently with verify-car
    let car = home.join("spool").join(records[0]["car_file"].as_str().unwrap());
    let verify = json_out(&["--json", "verify-car", car.to_str().unwrap(), "--proxy-did", proxy_did], &project);
    assert_eq!(verify["ok"], true);
    assert_eq!(verify["receipts"], 4);

    // --- tamper evidence: rewrite a deny into an allow inside a copied archive
    let tampered_dir = root.join("tampered");
    std::fs::create_dir_all(&tampered_dir).unwrap();
    let bytes = std::fs::read(&car).unwrap();
    let needle = b"\"decision\":\"deny\"";
    let pos = bytes.windows(needle.len()).position(|w| w == needle).expect("deny receipt in car");
    let mut forged = bytes.clone();
    forged.splice(pos..pos + needle.len(), b"\"decision\":\"allo\"".iter().copied());
    std::fs::write(tampered_dir.join("forged.car"), &forged).unwrap();
    let (ok, stdout, _) = wardline(
        &["--json", "audit", "export", "--home", home_s, "--spool-dir", tampered_dir.to_str().unwrap()],
        &project,
    );
    assert!(!ok, "tampered archives must fail the export");
    let forged_report: Value = serde_json::from_str(&stdout).unwrap();
    assert!(forged_report["summary"]["tampered"].as_u64().unwrap() >= 1, "{forged_report}");

    // --- doctor: everything healthy while the gateway runs
    let doctor = json_out(&["--json", "doctor", "--home", home_s], &project);
    assert_eq!(doctor["ok"], true, "doctor: {doctor}");
    let status = |name: &str| {
        doctor["checks"].as_array().unwrap().iter().find(|c| c["name"] == name).map(|c| c["status"].clone()).unwrap_or(Value::Null)
    };
    for check in ["ssrf_guard", "crl_watchdog", "agent_ucan", "policy_sync", "proxy", "spool_listener", "server.demo"] {
        assert_eq!(status(check), "pass", "doctor check {check}: {doctor}");
    }

    // with the gateway down, doctor fails closed with a non-zero exit
    drop(up);
    let (ok, stdout, _) = wardline(&["--json", "doctor", "--home", home_s], &project);
    assert!(!ok);
    let down: Value = serde_json::from_str(&stdout).unwrap();
    assert_eq!(down["ok"], false);

    let _ = std::fs::remove_dir_all(&root);
}

fn http_get_json(addr: &str, path: &str) -> Value {
    use std::io::Read;
    let mut stream = TcpStream::connect(addr).unwrap();
    write!(stream, "GET {path} HTTP/1.1\r\nHost: {addr}\r\nConnection: close\r\n\r\n").unwrap();
    let mut raw = String::new();
    stream.read_to_string(&mut raw).unwrap();
    let body = raw.split_once("\r\n\r\n").map(|(_, b)| b).unwrap_or("");
    serde_json::from_str(body).unwrap_or_else(|e| panic!("bad /health body ({e}): {raw}"))
}

fn is_cargo_build_dir(bin: &str) -> bool {
    bin.contains("/target/debug/") || bin.contains("/target/release/")
}

fn tool_call(id: u64, name: &str, arguments: Value) -> Value {
    json!({"jsonrpc":"2.0","id":id,"method":"tools/call","params":{"name":name,"arguments":arguments}})
}

fn handshake() -> Vec<Value> {
    vec![
        json!({"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"e2e","version":"1"}}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
    ]
}

/// Per-server settings (tool-argument host exceptions, timeout, process pool) and `uninit`.
#[test]
fn server_limits_and_uninit() {
    let root = std::env::temp_dir().join(format!("wardline-e2e-limits-{}", rand::random::<u64>()));
    let project = root.join("project");
    let home = root.join("home");
    std::fs::create_dir_all(&project).unwrap();
    let proxy_port = free_port();
    let spool_port = free_port();

    let mcp_json = project.join("mcp.json");
    let original = json!({
        "mcpServers": {
            "demo": { "command": BIN, "args": ["demo-server"], "env": { "DEMO_TOKEN": "s3cret-value" }, "disabled": false },
            "remote": { "type": "http", "url": "https://mcp.example.com/mcp" }
        },
        "editorSetting": { "keep": true }
    });
    std::fs::write(&mcp_json, serde_json::to_string_pretty(&original).unwrap()).unwrap();
    let home_s = home.to_str().unwrap();
    let cfg_s = mcp_json.to_str().unwrap();
    let listen = format!("127.0.0.1:{proxy_port}");
    let spool_listen = format!("127.0.0.1:{spool_port}");

    json_out(
        &["--json", "init", "--non-interactive", "--config", cfg_s, "--home", home_s, "--listen", &listen, "--spool-listen", &spool_listen],
        &project,
    );

    // operator edits: exceptions, a 2s budget, two processes
    let toml_path = home.join("wardline.toml");
    let text = std::fs::read_to_string(&toml_path).unwrap();
    let edited = text.replacen(
        "tools = [\"*\"]\n",
        "tools = [\"*\"]\ntimeout_secs = 2\nmax_concurrency = 2\nallow_arg_hosts = [\"localhost:3000\"]\n",
        1,
    );
    assert_ne!(text, edited);
    std::fs::write(&toml_path, &edited).unwrap();

    // an invalid exception is caught by doctor before the gateway starts
    std::fs::write(&toml_path, edited.replace("\"localhost:3000\"", "\"http://localhost\"")).unwrap();
    let (ok, stdout, _) = wardline(&["--json", "doctor", "--home", home_s], &project);
    assert!(!ok);
    let bad: Value = serde_json::from_str(&stdout).unwrap();
    let check = bad["checks"].as_array().unwrap().iter().find(|c| c["name"] == "server.demo").unwrap();
    assert_eq!(check["status"], "fail", "{check}");
    std::fs::write(&toml_path, &edited).unwrap();

    // re-running init (which re-renders wardline.toml) keeps the per-server settings
    json_out(&["--json", "init", "--non-interactive", "--config", cfg_s, "--home", home_s, "--allow-tools", "demo=fetch,sleep"], &project);
    let rerendered = std::fs::read_to_string(&toml_path).unwrap();
    for line in ["timeout_secs = 2", "max_concurrency = 2", "allow_arg_hosts = [\"localhost:3000\"]", "tools = [\"fetch\", \"sleep\"]"] {
        assert!(rerendered.contains(line), "missing `{line}` after re-init:\n{rerendered}");
    }

    let up = Command::new(BIN)
        .args(["--json", "up", "--home", home_s])
        .current_dir(&project)
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()
        .unwrap();
    let mut up = KillOnDrop(up);
    let mut ready_line = String::new();
    BufReader::new(up.0.stdout.take().unwrap()).read_line(&mut ready_line).unwrap();
    wait_for_port(proxy_port);

    let health = http_get_json(&listen, "/health");
    assert_eq!(
        health["mcp_server_details"]["demo"],
        json!({"transport":"stdio","arg_guard":true,"allow_arg_hosts":["localhost:3000"],"timeout_secs":2,"max_concurrency":2})
    );

    let rewritten: Value = serde_json::from_str(&std::fs::read_to_string(&mcp_json).unwrap()).unwrap();
    let entry = rewritten["mcpServers"]["demo"].clone();
    let mut reqs = handshake();
    reqs.extend([
        tool_call(1, "fetch", json!({"url": "http://localhost:3000/app"})),
        tool_call(2, "fetch", json!({"url": "http://localhost:8080/"})),
        tool_call(3, "fetch", json!({"url": "http://169.254.169.254/"})),
        tool_call(4, "sleep", json!({"ms": 3000})),
        tool_call(5, "sleep", json!({"ms": 10})),
    ]);
    let r = mcp_session(&entry, &project, &reqs);
    assert_eq!(r[1]["result"]["content"][0]["text"], "demo: would fetch http://localhost:3000/app", "{}", r[1]);
    assert!(r[2]["error"]["message"].as_str().unwrap().contains("egress guard"), "{}", r[2]);
    assert!(r[3]["error"]["message"].as_str().unwrap().contains("egress guard"), "{}", r[3]);
    assert!(r[4]["error"]["message"].as_str().unwrap().contains("timed out after 2s"), "{}", r[4]);
    // the timed-out process was replaced; the next call works
    assert_eq!(r[5]["result"]["content"][0]["text"], "slept 10ms", "{}", r[5]);

    // two processes: two 1.5s calls overlap instead of queueing (serial would take >= 3s)
    let started = Instant::now();
    let handles: Vec<_> = (0..2)
        .map(|i| {
            let (entry, project) = (entry.clone(), project.clone());
            std::thread::spawn(move || {
                let mut reqs = handshake();
                reqs.push(tool_call(10 + i, "sleep", json!({"ms": 1500})));
                mcp_session(&entry, &project, &reqs)
            })
        })
        .collect();
    for h in handles {
        let r = h.join().unwrap();
        assert_eq!(r[1]["result"]["content"][0]["text"], "slept 1500ms", "{}", r[1]);
    }
    let elapsed = started.elapsed();
    assert!(elapsed < Duration::from_millis(2700), "calls were serialized: {elapsed:?}");
    drop(up);

    // --- uninit: dry run shows the plan and writes nothing
    let before = std::fs::read_to_string(&mcp_json).unwrap();
    let plan = json_out(&["--json", "uninit", "--non-interactive", "--dry-run", "--home", home_s], &project);
    assert_eq!(plan["restored"], 1, "{plan}");
    let diff = plan["configs"].as_array().unwrap().iter().find_map(|c| c["diff"].as_str()).expect("a diff");
    assert!(diff.contains("+      \"command\""), "{diff}");
    assert!(!diff.contains("s3cret-value"), "secrets must be redacted from diffs");
    assert_eq!(std::fs::read_to_string(&mcp_json).unwrap(), before);

    // a later, unrelated edit to the client config survives uninit
    let mut doc: Value = serde_json::from_str(&before).unwrap();
    doc["addedLater"] = json!(1);
    std::fs::write(&mcp_json, serde_json::to_string_pretty(&doc).unwrap()).unwrap();

    // config discovered from the `source` recorded in wardline.toml (no --config needed)
    let out = json_out(&["--json", "uninit", "--non-interactive", "--home", home_s], &root);
    assert_eq!(out["restored"], 1, "{out}");
    assert!(out["configs"][0]["backup"].as_str().is_some());
    let restored: Value = serde_json::from_str(&std::fs::read_to_string(&mcp_json).unwrap()).unwrap();
    let mut expected = original.clone();
    expected["addedLater"] = json!(1);
    assert_eq!(restored, expected);

    // idempotent; and init re-wraps with the same id
    let again = json_out(&["--json", "uninit", "--non-interactive", "--home", home_s], &root);
    assert_eq!(again["restored"], 0);
    let rewrap = json_out(&["--json", "init", "--non-interactive", "--config", cfg_s, "--home", home_s], &project);
    assert_eq!(rewrap["wrapped_servers"], json!(["demo"]));
    assert!(std::fs::read_to_string(&toml_path).unwrap().contains("timeout_secs = 2"));
    if is_cargo_build_dir(BIN) {
        assert!(rewrap["warnings"][0].as_str().unwrap().contains("build artifact"), "{rewrap}");
    }

    // moving to an installed binary re-points already-wrapped entries in place
    let installed = root.join("bin").join("wardline");
    std::fs::create_dir_all(installed.parent().unwrap()).unwrap();
    std::fs::copy(BIN, &installed).unwrap();
    let moved = json_out(
        &["--json", "init", "--non-interactive", "--config", cfg_s, "--home", home_s, "--wardline-bin", installed.to_str().unwrap()],
        &project,
    );
    assert_eq!(moved["configs"][0]["servers"][0]["action"], "update_binary", "{moved}");
    assert_eq!(moved["warnings"], json!([]));
    let doc: Value = serde_json::from_str(&std::fs::read_to_string(&mcp_json).unwrap()).unwrap();
    assert_eq!(doc["mcpServers"]["demo"]["command"], installed.to_str().unwrap());
    assert_eq!(doc["mcpServers"]["demo"]["args"][0], "mcp-stdio");

    let _ = std::fs::remove_dir_all(&root);
}

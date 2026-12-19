//! CLI round-trip: keygen -> mint -> verify signatures; spool receipts -> verify-car.

use std::process::Command;

use wardline_core::chain::verify_token_signature;
use wardline_core::keys::{did_for_signing_key, generate_signing_key};
use wardline_spool::Spooler;

fn wardline(args: &[&str]) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_wardline"))
        .args(args)
        .output()
        .expect("failed to run wardline binary")
}

#[test]
fn keygen_and_mint_roundtrip() {
    let dir = std::env::temp_dir().join(format!("wardline-cli-test-{}", rand::random::<u64>()));
    std::fs::create_dir_all(&dir).unwrap();
    let key_path = dir.join("key.json");

    // keygen --out
    let out = wardline(&["keygen", "--out", key_path.to_str().unwrap()]);
    assert!(out.status.success(), "keygen failed: {}", String::from_utf8_lossy(&out.stderr));
    let key_json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&key_path).unwrap()).unwrap();
    assert!(key_json["did"].as_str().unwrap().starts_with("did:key:z6Mk"));
    assert_eq!(key_json["secret_hex"].as_str().unwrap().len(), 64);

    // mint with the key file
    let aud = did_for_signing_key(&generate_signing_key());
    let out = wardline(&[
        "mint",
        "--iss-key", key_path.to_str().unwrap(),
        "--aud", &aud,
        "--with", "fs://workspace/repo/src/",
        "--can", "fs/read",
        "--nb", "{\"max_bytes\":1024}",
        "--ttl", "600",
        "--epoch", "14",
    ]);
    assert!(out.status.success(), "mint failed: {}", String::from_utf8_lossy(&out.stderr));
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("cid: b"), "expected cid on stderr: {stderr}");

    let token: wardline_core::UcanToken = serde_json::from_slice(&out.stdout).unwrap();
    verify_token_signature(&token).unwrap();
    assert_eq!(token.aud, aud);
    assert_eq!(token.nnc_epoch(), Some(14));
    assert_eq!(token.att[0].with, "fs://workspace/repo/src/");

    let _ = std::fs::remove_dir_all(&dir);
}

#[tokio::test]
async fn verify_car_roundtrip() {
    use base64::Engine;
    use ed25519_dalek::Signer;

    let dir = std::env::temp_dir().join(format!("wardline-cli-car-{}", rand::random::<u64>()));
    tokio::fs::create_dir_all(&dir).await.unwrap();
    let spool = Spooler::new(&dir, generate_signing_key(), None);
    let proxy_key = generate_signing_key();
    let proxy_did = did_for_signing_key(&proxy_key);

    // build a three-step session of properly signed receipts
    let mut prev = String::new();
    for seq in 0..3u64 {
        let mut r = wardline_spool::ToolReceipt {
            session_id: "cli-sess".into(),
            seq,
            prev_cid: prev.clone(),
            actor_did: "did:key:z6Mkworker".into(),
            auth_ucan_cid: "bafyucan".into(),
            capability: serde_json::json!({"with": "fs://workspace/r/x", "can": "fs/read"}),
            input_sha256: "00".into(),
            output_sha256: "11".into(),
            ts: 1000 + seq,
            signer_did: proxy_did.clone(),
            ..Default::default()
        };
        let sig = proxy_key.sign(&r.canonical_bytes());
        r.sig = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(sig.to_bytes());
        prev = spool.ingest(&r).await.unwrap();
    }
    spool.finalize("cli-sess").await.unwrap();

    let car_path = dir.join("cli-sess.car");
    let item_path = dir.join("cli-sess.ans104");

    // verify-car with ans104 bundle and proxy-did enforcement
    let out = wardline(&[
        "verify-car",
        car_path.to_str().unwrap(),
        "--ans104", item_path.to_str().unwrap(),
        "--proxy-did", &proxy_did,
    ]);
    assert!(out.status.success(), "verify-car failed: {}", String::from_utf8_lossy(&out.stderr));
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(stdout.contains("3 receipts verified"), "unexpected output: {stdout}");

    // wrong proxy did is rejected
    let wrong = did_for_signing_key(&generate_signing_key());
    let out = wardline(&[
        "verify-car",
        car_path.to_str().unwrap(),
        "--proxy-did", &wrong,
    ]);
    assert!(!out.status.success(), "verify-car should fail for wrong proxy did");

    // corrupted car (flip a byte in the last block) is rejected
    let mut corrupted = std::fs::read(&car_path).unwrap();
    let n = corrupted.len();
    corrupted[n - 5] ^= 0xff;
    let bad_path = dir.join("corrupted.car");
    std::fs::write(&bad_path, &corrupted).unwrap();
    let out = wardline(&["verify-car", bad_path.to_str().unwrap()]);
    assert!(!out.status.success(), "verify-car should fail for corrupted content");

    let _ = std::fs::remove_dir_all(&dir);
}

// ---------- mcp-call / mcp-stdio against a live proxy ----------

use std::io::Write as _;
use std::net::SocketAddr;
use std::sync::Arc;

/// run the wardline binary without blocking the tokio runtime thread: the test proxy
/// server shares this runtime, so a synchronous wait would deadlock it
async fn wardline_async(args: Vec<String>) -> std::process::Output {
    tokio::task::spawn_blocking(move || {
        Command::new(env!("CARGO_BIN_EXE_wardline")).args(&args).output().expect("failed to run wardline binary")
    })
    .await
    .unwrap()
}

struct McpFixture {
    proxy_addr: SocketAddr,
    dir: std::path::PathBuf,
    worker_key_path: std::path::PathBuf,
    ucan_path: std::path::PathBuf,
}

async fn spawn_mock_upstream(response: serde_json::Value) -> SocketAddr {
    use axum::extract::State as AxumState;
    use axum::routing::post;
    use axum::Json;
    async fn handler(AxumState(resp): AxumState<serde_json::Value>, Json(_body): Json<serde_json::Value>) -> Json<serde_json::Value> {
        Json(resp)
    }
    let app = axum::Router::new().route("/mcp", post(handler)).with_state(response);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    addr
}

/// keygen root + worker via the CLI, mint a root-issued mcp token, and spawn an in-process
/// proxy pinned to a mock upstream. tool_names narrows the grant to the "issues" tool.
async fn mcp_fixture() -> McpFixture {
    let dir = std::env::temp_dir().join(format!("wardline-cli-mcp-{}", rand::random::<u64>()));
    std::fs::create_dir_all(&dir).unwrap();
    let root_key_path = dir.join("root.json");
    let worker_key_path = dir.join("worker.json");
    let ucan_path = dir.join("ucan.json");

    let out = wardline(&["keygen", "--out", root_key_path.to_str().unwrap()]);
    assert!(out.status.success());
    let out = wardline(&["keygen", "--out", worker_key_path.to_str().unwrap()]);
    assert!(out.status.success());

    let root_json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&root_key_path).unwrap()).unwrap();
    let worker_json: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&worker_key_path).unwrap()).unwrap();
    let root_did = root_json["did"].as_str().unwrap().to_string();
    let worker_did = worker_json["did"].as_str().unwrap().to_string();

    // mint via the CLI: root delegates the whole server to the worker, narrowed by tool_names
    let out = wardline(&[
        "mint",
        "--iss-key", root_key_path.to_str().unwrap(),
        "--aud", &worker_did,
        "--with", "mcp://server-a/",
        "--can", "mcp/*",
        "--nb", "{\"tool_names\":[\"issues\"]}",
        "--ttl", "300",
    ]);
    assert!(out.status.success(), "mint failed: {}", String::from_utf8_lossy(&out.stderr));
    std::fs::write(&ucan_path, &out.stdout).unwrap();

    // mock upstream + in-process proxy
    let upstream = spawn_mock_upstream(serde_json::json!({
        "jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "upstream-ok"}]}
    }))
    .await;
    let mut servers = std::collections::HashMap::new();
    servers.insert("server-a".to_string(), format!("http://{upstream}/mcp"));
    let state = Arc::new(
        wardline_proxy::AppState::new(vec![root_did], generate_signing_key(), None)
            .with_mcp_servers(servers, true),
    );
    state.store.note_sync(wardline_proxy::now_secs());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            axum::serve(listener, wardline_proxy::router(state)).await.unwrap();
        });
    }

    McpFixture { proxy_addr, dir, worker_key_path, ucan_path }
}

impl Drop for McpFixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[tokio::test]
async fn mcp_call_roundtrip() {
    let fx = mcp_fixture().await;
    let proxy = format!("http://{}", fx.proxy_addr);

    // tools/call for the allowlisted tool succeeds end to end
    let out = wardline_async(vec![
        "mcp-call".into(),
        "--proxy".into(), proxy.clone(),
        "--worker-key".into(), fx.worker_key_path.to_str().unwrap().to_string(),
        "--ucan".into(), fx.ucan_path.to_str().unwrap().to_string(),
        "--server".into(), "server-a".into(),
        "--method".into(), "tools/call".into(),
        "--tool".into(), "issues".into(),
        "--args".into(), "{\"q\":\"x\"}".into(),
    ]).await;
    assert!(out.status.success(), "mcp-call failed: {}", String::from_utf8_lossy(&out.stderr));
    let resp: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(resp["result"]["content"][0]["text"], "upstream-ok");

    // tools/list passes despite tool_names (listing is not a call)
    let out = wardline_async(vec![
        "mcp-call".into(),
        "--proxy".into(), proxy.clone(),
        "--worker-key".into(), fx.worker_key_path.to_str().unwrap().to_string(),
        "--ucan".into(), fx.ucan_path.to_str().unwrap().to_string(),
        "--server".into(), "server-a".into(),
        "--method".into(), "tools/list".into(),
    ]).await;
    assert!(out.status.success(), "tools/list failed: {}", String::from_utf8_lossy(&out.stderr));

    // a non-allowlisted tool is rejected by the proxy and the CLI exits nonzero
    let out = wardline_async(vec![
        "mcp-call".into(),
        "--proxy".into(), proxy.clone(),
        "--worker-key".into(), fx.worker_key_path.to_str().unwrap().to_string(),
        "--ucan".into(), fx.ucan_path.to_str().unwrap().to_string(),
        "--server".into(), "server-a".into(),
        "--method".into(), "tools/call".into(),
        "--tool".into(), "delete_repo".into(),
    ]).await;
    assert!(!out.status.success(), "delete_repo must be rejected");
    assert!(String::from_utf8_lossy(&out.stderr).contains("403"));
}

#[tokio::test]
async fn mcp_stdio_pipe_roundtrip() {
    let fx = mcp_fixture().await;
    let proxy = format!("http://{}", fx.proxy_addr);

    let worker_key = fx.worker_key_path.to_str().unwrap().to_string();
    let ucan = fx.ucan_path.to_str().unwrap().to_string();
    let out = tokio::task::spawn_blocking(move || {
        let mut child = Command::new(env!("CARGO_BIN_EXE_wardline"))
            .args([
                "mcp-stdio",
                "--proxy", &proxy,
                "--worker-key", &worker_key,
                "--ucan", &ucan,
                "--server", "server-a",
            ])
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();

        let input = concat!(
            "{\"jsonrpc\":\"2.0\",\"id\":10,\"method\":\"tools/list\"}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":11,\"method\":\"tools/call\",\"params\":{\"name\":\"issues\",\"arguments\":{}}}\n",
            "{\"jsonrpc\":\"2.0\",\"id\":12,\"method\":\"tools/call\",\"params\":{\"name\":\"delete_repo\",\"arguments\":{}}}\n",
        );
        child.stdin.take().unwrap().write_all(input.as_bytes()).unwrap();
        child.wait_with_output().unwrap()
    })
    .await
    .unwrap();
    assert!(out.status.success(), "mcp-stdio exited badly: {}", String::from_utf8_lossy(&out.stderr));

    let stdout = String::from_utf8_lossy(&out.stdout);
    let lines: Vec<serde_json::Value> = stdout
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3, "expected 3 responses: {stdout}");

    // tools/list forwarded, id rebound to the client's id
    assert_eq!(lines[0]["id"], 10);
    assert!(lines[0].get("error").is_none(), "tools/list errored: {}", lines[0]);

    // allowlisted call forwarded
    assert_eq!(lines[1]["id"], 11);
    assert!(lines[1].get("error").is_none(), "issues call errored: {}", lines[1]);

    // rejected call comes back as a jsonrpc -32000 error, not a bridge crash
    assert_eq!(lines[2]["id"], 12);
    assert_eq!(lines[2]["error"]["code"], -32000);
}

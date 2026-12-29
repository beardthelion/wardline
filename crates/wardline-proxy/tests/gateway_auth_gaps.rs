//! Regression tests for gateway authorization gaps found by the Blood gateway model
//! against wardline commit ee19a86: queued revocation/epoch TOCTOU, ancestor CID
//! revocation, missing-nnc epoch bypass, empty tool_names widening, and allowed
//! tools/list without a receipt. Each test fails on ee19a86 and passes with the fixes.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use wardline_core::attenuation::{verify_delegation_hop, Capability, UcanToken};
use wardline_core::chain::{sign_pop_message, sign_token};
use wardline_core::keys::{did_for_signing_key, generate_signing_key};
use wardline_core::revocation::{SignedEpochUpdate, SignedRevocation};
use wardline_proxy::upstream::{McpUpstream, StdioLimits, StdioServerConfig, StdioUpstream};
use wardline_proxy::{now_secs, router, AppState};
use wardline_spool::server::serve_tcp;
use wardline_spool::Spooler;

fn cap(with: &str, can: &str) -> Capability {
    Capability { with: with.into(), can: can.into(), nb: BTreeMap::new() }
}

fn cap_nb(with: &str, can: &str, nb: Value) -> Capability {
    let map = nb.as_object().unwrap().iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    Capability { with: with.into(), can: can.into(), nb: map }
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

/// Deterministic mock stdio MCP server in Python:
/// - answers initialize
/// - answers tools/list with read_file, slow, fast, delete_all
/// - for tools/call "slow": touches SLOW_READY file, waits for SLOW_RELEASE file (up to 5s), replies ok
/// - for any other tools/call: appends tool name to CALL_LOG file and replies ok
fn mock_mcp_script() -> String {
    r#"
import json, os, sys, time

ready = os.environ.get("MOCK_SLOW_READY", "")
release = os.environ.get("MOCK_SLOW_RELEASE", "")
log = os.environ.get("MOCK_CALL_LOG", "")

for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    mid = msg.get("id")
    method = msg.get("method", "")
    if mid is None:
        continue
    if method == "initialize":
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"protocolVersion": "2025-06-18", "capabilities": {"tools": {}}, "serverInfo": {"name": "mock", "version": "0.1"}}}
    elif method == "tools/list":
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"tools": [{"name": "read_file"}, {"name": "slow"}, {"name": "fast"}, {"name": "delete_all"}]}}
    elif method == "tools/call":
        name = msg.get("params", {}).get("name", "")
        if name == "slow" and ready and release:
            open(ready, "w").close()
            deadline = time.time() + 5.0
            while not os.path.exists(release) and time.time() < deadline:
                time.sleep(0.01)
        if log:
            with open(log, "a") as f:
                f.write(name + "\n")
        resp = {"jsonrpc": "2.0", "id": mid, "result": {"content": [{"type": "text", "text": "executed:" + name}]}}
    else:
        resp = {"jsonrpc": "2.0", "id": mid, "error": {"code": -32601, "message": "unknown"}}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"#
    .to_string()
}

struct McpBed {
    proxy_addr: SocketAddr,
    state: Arc<AppState>,
    work_dir: PathBuf,
}

async fn start_mcp_bed(root_did: &str, slow_ready: Option<&Path>, slow_release: Option<&Path>, call_log: &Path) -> McpBed {
    let work_dir = std::env::temp_dir().join(format!("wardline-repro-{}", rand::random::<u64>()));
    std::fs::create_dir_all(&work_dir).unwrap();
    let script_path = work_dir.join("mock_mcp.py");
    std::fs::write(&script_path, mock_mcp_script()).unwrap();

    let spool_dir = work_dir.join("spool");
    std::fs::create_dir_all(&spool_dir).unwrap();
    let spool = Spooler::new(&spool_dir, generate_signing_key(), None);
    let spool_listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let spool_addr = spool_listener.local_addr().unwrap();
    {
        let spool = Arc::clone(&spool);
        tokio::spawn(async move {
            let _ = serve_tcp(spool, spool_listener).await;
        });
    }

    let mut env = BTreeMap::new();
    env.insert("MOCK_CALL_LOG".into(), call_log.to_string_lossy().into_owned());
    if let Some(p) = slow_ready {
        env.insert("MOCK_SLOW_READY".into(), p.to_string_lossy().into_owned());
    }
    if let Some(p) = slow_release {
        env.insert("MOCK_SLOW_RELEASE".into(), p.to_string_lossy().into_owned());
    }

    let cfg = StdioServerConfig {
        command: "python3".into(),
        args: vec![script_path.to_string_lossy().into_owned()],
        env,
        cwd: None,
    };
    let upstream = StdioUpstream::with_limits(
        cfg,
        StdioLimits { timeout: Duration::from_secs(10), max_concurrency: 1 },
    );

    let mut app = AppState::new(
        vec![root_did.to_string()],
        generate_signing_key(),
        Some(spool_addr.to_string()),
    );
    app.mcp_servers.insert("srv".into(), McpUpstream::Stdio(Box::new(upstream)));
    let state = Arc::new(app);
    state.store.note_sync(now_secs());

    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            axum::serve(listener, router(state)).await.unwrap();
        });
    }

    McpBed { proxy_addr, state, work_dir }
}

fn build_mcp_envelope(
    worker_key: &SigningKey,
    worker_did: &str,
    ucan: &UcanToken,
    prf: &[UcanToken],
    server: &str,
    rpc: &Value,
    session_id: &str,
) -> Value {
    let method = rpc["method"].as_str().unwrap();
    let resource = match method {
        "tools/call" => format!("mcp://{}/{}", server, rpc["params"]["name"].as_str().unwrap()),
        "tools/list" => format!("mcp://{}/", server),
        _ => format!("mcp://{}/", server),
    };
    let rpc_bytes = serde_json::to_vec(rpc).unwrap();
    let body_sha256 = sha256_hex(&rpc_bytes);
    let ts = now_secs();
    let pop = sign_pop_message(worker_key, "POST", &resource, &body_sha256, ts);
    json!({
        "auth": {
            "ucan_token": ucan,
            "prf_tokens": prf,
            "pop_signature": pop,
            "pop_timestamp": ts,
            "worker_did": worker_did,
            "session_id": session_id,
        },
        "server": server,
        "rpc": rpc,
    })
}

async fn wait_for_file(path: &Path, timeout: Duration) -> bool {
    let deadline = tokio::time::Instant::now() + timeout;
    while tokio::time::Instant::now() < deadline {
        if path.exists() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    false
}

/// Gap 1 (Invariant I4 / I1):
/// Call 2 passes verify_delegation and queues on StdioUpstream::permits (max_concurrency=1).
/// While Call 2 is queued, POST /revoke revokes its leaf CID and returns 200.
/// When Call 1 finishes, Call 2 acquires the permit and executes on the MCP server anyway.
#[tokio::test]
async fn queued_call_denied_after_leaf_revocation() {
    let root_key = generate_signing_key();
    let worker_key = generate_signing_key();
    let root_did = did_for_signing_key(&root_key);
    let worker_did = did_for_signing_key(&worker_key);
    let now = now_secs();

    let mut leaf = UcanToken {
        ucv: "0.10.0".into(),
        iss: root_did.clone(),
        aud: worker_did.clone(),
        nbf: now - 10,
        exp: now + 60,
        nnc: Some("epoch:1:repro-rev".into()),
        att: vec![cap("mcp://srv/", "mcp/*")],
        fct: BTreeMap::new(),
        prf: vec![],
        sig: String::new(),
    };
    sign_token(&mut leaf, &root_key);

    let tmp = std::env::temp_dir().join(format!("wardline-qrev-{}", rand::random::<u64>()));
    std::fs::create_dir_all(&tmp).unwrap();
    let ready = tmp.join("slow.ready");
    let release = tmp.join("slow.release");
    let log = tmp.join("calls.log");

    let bed = start_mcp_bed(&root_did, Some(&ready), Some(&release), &log).await;
    let client = reqwest::Client::new();
    let url = format!("http://{}/mcp", bed.proxy_addr);

    // Call 1: holds the single stdio permit
    let rpc1 = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "slow", "arguments": {}}});
    let env1 = build_mcp_envelope(&worker_key, &worker_did, &leaf, &[], "srv", &rpc1, "sess-qrev");
    let c1 = client.clone();
    let u1 = url.clone();
    let h1 = tokio::spawn(async move { c1.post(&u1).json(&env1).send().await.unwrap() });

    assert!(wait_for_file(&ready, Duration::from_secs(3)).await, "slow call never reached mock MCP server");

    // Call 2: passes verify_delegation, then blocks at self.permits.acquire().await
    let rpc2 = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fast", "arguments": {}}});
    let env2 = build_mcp_envelope(&worker_key, &worker_did, &leaf, &[], "srv", &rpc2, "sess-qrev");
    let c2 = client.clone();
    let u2 = url.clone();
    let h2 = tokio::spawn(async move { c2.post(&u2).json(&env2).send().await.unwrap() });

    // Give Call 2 time to pass verify_delegation and block on permits.acquire().await
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Commit revocation of leaf CID while Call 2 is queued
    let mut rev = SignedRevocation {
        iss: root_did.clone(),
        revoke_cid: leaf.cid(),
        reason: "compromised while queued".into(),
        ts: now_secs(),
        sig: String::new(),
    };
    rev.sign(&root_key);
    let rev_resp = client
        .post(format!("http://{}/revoke", bed.proxy_addr))
        .json(&json!({ "revocation": rev }))
        .send()
        .await
        .unwrap();
    assert_eq!(rev_resp.status(), 200);
    assert!(bed.state.store.is_revoked(&leaf.cid()));

    // Release Call 1 so Call 2 acquires the permit
    std::fs::write(&release, b"go").unwrap();

    let r1 = h1.await.unwrap();
    let r2 = h2.await.unwrap();
    assert_eq!(r1.status(), 200);
    // Call 2 was revoked while queued: denied before forwarding, never reaches the server
    assert_eq!(r2.status(), 403, "queued call must be denied after its token is revoked");
    let calls = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(calls.contains("slow"), "call 1 should have executed");
    assert!(!calls.contains("fast"), "mock MCP server executed fast after revocation");
    // receipts for sess-qrev: allow (call 1) + deny (call 2)
    let (seq, _) = bed.state.tracker.next("sess-qrev");
    assert_eq!(seq, 2, "expected one allow and one deny receipt");

    let _ = std::fs::remove_dir_all(&tmp);
    let _ = std::fs::remove_dir_all(&bed.work_dir);
}

/// Gap 2 (Invariant I4 / I1):
/// Same queue TOCTOU with POST /epoch bumping min_epoch above the queued token's epoch.
#[tokio::test]
async fn queued_call_denied_after_epoch_bump() {
    let root_key = generate_signing_key();
    let worker_key = generate_signing_key();
    let root_did = did_for_signing_key(&root_key);
    let worker_did = did_for_signing_key(&worker_key);
    let now = now_secs();

    let mut leaf = UcanToken {
        ucv: "0.10.0".into(),
        iss: root_did.clone(),
        aud: worker_did.clone(),
        nbf: now - 10,
        exp: now + 60,
        nnc: Some("epoch:1:repro-epoch".into()),
        att: vec![cap("mcp://srv/", "mcp/*")],
        fct: BTreeMap::new(),
        prf: vec![],
        sig: String::new(),
    };
    sign_token(&mut leaf, &root_key);

    let tmp = std::env::temp_dir().join(format!("wardline-qep-{}", rand::random::<u64>()));
    std::fs::create_dir_all(&tmp).unwrap();
    let ready = tmp.join("slow.ready");
    let release = tmp.join("slow.release");
    let log = tmp.join("calls.log");

    let bed = start_mcp_bed(&root_did, Some(&ready), Some(&release), &log).await;
    let client = reqwest::Client::new();
    let url = format!("http://{}/mcp", bed.proxy_addr);

    let rpc1 = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "slow", "arguments": {}}});
    let env1 = build_mcp_envelope(&worker_key, &worker_did, &leaf, &[], "srv", &rpc1, "sess-qep");
    let c1 = client.clone();
    let u1 = url.clone();
    let h1 = tokio::spawn(async move { c1.post(&u1).json(&env1).send().await.unwrap() });

    assert!(wait_for_file(&ready, Duration::from_secs(3)).await);

    let rpc2 = json!({"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "fast", "arguments": {}}});
    let env2 = build_mcp_envelope(&worker_key, &worker_did, &leaf, &[], "srv", &rpc2, "sess-qep");
    let c2 = client.clone();
    let u2 = url.clone();
    let h2 = tokio::spawn(async move { c2.post(&u2).json(&env2).send().await.unwrap() });

    tokio::time::sleep(Duration::from_millis(100)).await;

    // Bump epoch watermark for root_did from 0 to 2 while Call 2 is queued
    let mut upd = SignedEpochUpdate {
        iss: root_did.clone(),
        target_did: root_did.clone(),
        min_epoch: 2,
        ts: now_secs(),
        sig: String::new(),
    };
    upd.sign(&root_key);
    let ep_resp = client
        .post(format!("http://{}/epoch", bed.proxy_addr))
        .json(&upd)
        .send()
        .await
        .unwrap();
    assert_eq!(ep_resp.status(), 200);
    assert_eq!(bed.state.store.min_epoch(&root_did), 2);

    std::fs::write(&release, b"go").unwrap();

    let r1 = h1.await.unwrap();
    let r2 = h2.await.unwrap();
    assert_eq!(r1.status(), 200);
    // Call 2 fell below the epoch watermark while queued: denied before forwarding
    assert_eq!(r2.status(), 403, "queued call must be denied after the epoch bump");
    let calls = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(calls.contains("slow"), "call 1 should have executed");
    assert!(!calls.contains("fast"), "mock MCP server executed fast after epoch bump");
    let (seq, _) = bed.state.tracker.next("sess-qep");
    assert_eq!(seq, 2, "expected one allow and one deny receipt");

    let _ = std::fs::remove_dir_all(&tmp);
    let _ = std::fs::remove_dir_all(&bed.work_dir);
}

/// Gap 3 (Invariant I1):
/// Revoking an ancestor (root or intermediate) token CID in prf_tokens does NOT block
/// a delegated leaf token, because RevocationStore::check_token only checks leaf.cid().
#[tokio::test]
async fn revoked_ancestor_cid_blocks_descendant() {
    let root_key = generate_signing_key();
    let mid_key = generate_signing_key();
    let leaf_key = generate_signing_key();
    let root_did = did_for_signing_key(&root_key);
    let mid_did = did_for_signing_key(&mid_key);
    let leaf_did = did_for_signing_key(&leaf_key);
    let now = now_secs();

    let mut root = UcanToken {
        ucv: "0.10.0".into(),
        iss: root_did.clone(),
        aud: mid_did.clone(),
        nbf: now - 10,
        exp: now + 60,
        nnc: Some("epoch:1:root".into()),
        att: vec![cap("mcp://srv/", "mcp/*")],
        fct: BTreeMap::new(),
        prf: vec![],
        sig: String::new(),
    };
    sign_token(&mut root, &root_key);

    let mut leaf = UcanToken {
        ucv: "0.10.0".into(),
        iss: mid_did.clone(),
        aud: leaf_did.clone(),
        nbf: now - 10,
        exp: now + 60,
        nnc: Some("epoch:1:leaf".into()),
        att: vec![cap("mcp://srv/", "mcp/call")],
        fct: BTreeMap::new(),
        prf: vec![root.cid()],
        sig: String::new(),
    };
    sign_token(&mut leaf, &mid_key);

    let log = std::env::temp_dir().join(format!("wardline-anc-{}.log", rand::random::<u64>()));
    let bed = start_mcp_bed(&root_did, None, None, &log).await;
    let client = reqwest::Client::new();

    // Revoke the root (ancestor) token CID
    let mut rev = SignedRevocation {
        iss: root_did.clone(),
        revoke_cid: root.cid(),
        reason: "revoke root delegation".into(),
        ts: now_secs(),
        sig: String::new(),
    };
    rev.sign(&root_key);
    let rev_resp = client
        .post(format!("http://{}/revoke", bed.proxy_addr))
        .json(&json!({ "revocation": rev }))
        .send()
        .await
        .unwrap();
    assert_eq!(rev_resp.status(), 200);
    assert!(bed.state.store.is_revoked(&root.cid()));

    // Leaf token citing the revoked root token in prf_tokens must be denied
    let rpc = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {}}});
    let env = build_mcp_envelope(&leaf_key, &leaf_did, &leaf, &[root], "srv", &rpc, "sess-anc");
    let resp = client.post(format!("http://{}/mcp", bed.proxy_addr)).json(&env).send().await.unwrap();
    assert_eq!(resp.status(), 403, "revoked ancestor CID must block its descendants");
    let calls = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(!calls.contains("read_file"), "mock MCP server executed a call under a revoked ancestor");

    let _ = std::fs::remove_file(&log);
    let _ = std::fs::remove_dir_all(&bed.work_dir);
}

/// Gap 4 (Invariant I1):
/// A delegated leaf token with nnc: None bypasses epoch watermarks on its root issuer,
/// because RevocationStore::check_token only checks epochs inside if let Some(epoch) = token.nnc_epoch().
#[tokio::test]
async fn child_without_nnc_cannot_escape_epoch_bump() {
    let root_key = generate_signing_key();
    let worker_key = generate_signing_key();
    let root_did = did_for_signing_key(&root_key);
    let worker_did = did_for_signing_key(&worker_key);
    let now = now_secs();

    let mut root = UcanToken {
        ucv: "0.10.0".into(),
        iss: root_did.clone(),
        aud: worker_did.clone(),
        nbf: now - 10,
        exp: now + 60,
        nnc: Some("epoch:1:root".into()),
        att: vec![cap("mcp://srv/", "mcp/*")],
        fct: BTreeMap::new(),
        prf: vec![],
        sig: String::new(),
    };
    sign_token(&mut root, &root_key);

    // Worker self-delegates a leaf token with nnc: None
    let mut leaf = UcanToken {
        ucv: "0.10.0".into(),
        iss: worker_did.clone(),
        aud: worker_did.clone(),
        nbf: now - 10,
        exp: now + 60,
        nnc: None,
        att: vec![cap("mcp://srv/", "mcp/call")],
        fct: BTreeMap::new(),
        prf: vec![root.cid()],
        sig: String::new(),
    };
    sign_token(&mut leaf, &worker_key);

    let log = std::env::temp_dir().join(format!("wardline-nnc-{}.log", rand::random::<u64>()));
    let bed = start_mcp_bed(&root_did, None, None, &log).await;
    let client = reqwest::Client::new();

    // Root bumps min_epoch to 2 (invalidating all epoch 1 delegations)
    let mut upd = SignedEpochUpdate {
        iss: root_did.clone(),
        target_did: root_did.clone(),
        min_epoch: 2,
        ts: now_secs(),
        sig: String::new(),
    };
    upd.sign(&root_key);
    let ep_resp = client.post(format!("http://{}/epoch", bed.proxy_addr)).json(&upd).send().await.unwrap();
    assert_eq!(ep_resp.status(), 200);

    let rpc = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "read_file", "arguments": {}}});
    let env = build_mcp_envelope(&worker_key, &worker_did, &leaf, &[root], "srv", &rpc, "sess-nnc");
    let resp = client.post(format!("http://{}/mcp", bed.proxy_addr)).json(&env).send().await.unwrap();
    // the hop is rejected: a child may not drop its parent's epoch (attenuation errors are 400)
    assert_eq!(resp.status(), 400, "leaf with nnc=None must not bypass the epoch watermark");
    let calls = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(!calls.contains("read_file"), "mock MCP server executed a call that escaped the epoch bump");

    let _ = std::fs::remove_file(&log);
    let _ = std::fs::remove_dir_all(&bed.work_dir);
}

/// Gap 5 (Invariant I3):
/// Empty tool_names: [] widens a delegated UCAN capability:
/// caveats_narrowed accepts [] as a subset of ["read_file"], and caveats.rs skips enforcement when empty.
#[tokio::test]
async fn empty_tool_names_does_not_widen_parent_allowlist() {
    let root_key = generate_signing_key();
    let worker_key = generate_signing_key();
    let root_did = did_for_signing_key(&root_key);
    let worker_did = did_for_signing_key(&worker_key);
    let now = now_secs();

    // Parent restricts worker strictly to ["read_file"]
    let mut parent = UcanToken {
        ucv: "0.10.0".into(),
        iss: root_did.clone(),
        aud: worker_did.clone(),
        nbf: now - 10,
        exp: now + 60,
        nnc: Some("epoch:1:parent".into()),
        att: vec![cap_nb("mcp://srv/", "mcp/call", json!({ "tool_names": ["read_file"] }))],
        fct: BTreeMap::new(),
        prf: vec![],
        sig: String::new(),
    };
    sign_token(&mut parent, &root_key);

    // Worker mints child with tool_names: []
    let mut child = UcanToken {
        ucv: "0.10.0".into(),
        iss: worker_did.clone(),
        aud: worker_did.clone(),
        nbf: now - 10,
        exp: now + 60,
        nnc: Some("epoch:1:child".into()),
        att: vec![cap_nb("mcp://srv/", "mcp/call", json!({ "tool_names": [] }))],
        fct: BTreeMap::new(),
        prf: vec![parent.cid()],
        sig: String::new(),
    };
    sign_token(&mut child, &worker_key);

    // 1. [] is a subset of ["read_file"], so the hop itself is a valid narrowing...
    assert!(verify_delegation_hop(&parent, &child).is_ok());

    let log = std::env::temp_dir().join(format!("wardline-tn-{}.log", rand::random::<u64>()));
    let bed = start_mcp_bed(&root_did, None, None, &log).await;
    let client = reqwest::Client::new();

    // Sanity check: calling delete_all directly with parent is DENIED (403)
    let rpc_del = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "delete_all", "arguments": {}}});
    let env_parent = build_mcp_envelope(&worker_key, &worker_did, &parent, &[], "srv", &rpc_del, "sess-tn");
    let resp_parent = client.post(format!("http://{}/mcp", bed.proxy_addr)).json(&env_parent).send().await.unwrap();
    assert_eq!(resp_parent.status(), 403);

    // 2. ...and at runtime [] allows no tool, so delete_all is denied
    let env_child = build_mcp_envelope(&worker_key, &worker_did, &child, &[parent], "srv", &rpc_del, "sess-tn");
    let resp_child = client.post(format!("http://{}/mcp", bed.proxy_addr)).json(&env_child).send().await.unwrap();
    assert_eq!(resp_child.status(), 403, "tool_names=[] must not widen the parent allowlist");
    let calls = std::fs::read_to_string(&log).unwrap_or_default();
    assert!(!calls.contains("delete_all"), "mock MCP server executed delete_all");

    let _ = std::fs::remove_file(&log);
    let _ = std::fs::remove_dir_all(&bed.work_dir);
}

/// Gap 6 (Invariant I2):
/// Allowed tools/list calls emit 0 receipts (lib.rs:713 checks if can == "mcp/call"),
/// whereas denied tools/list calls emit 1 deny receipt (lib.rs:735).
#[tokio::test]
async fn allowed_tools_list_emits_receipt() {
    let root_key = generate_signing_key();
    let worker_key = generate_signing_key();
    let root_did = did_for_signing_key(&root_key);
    let worker_did = did_for_signing_key(&worker_key);
    let now = now_secs();

    let mut token = UcanToken {
        ucv: "0.10.0".into(),
        iss: root_did.clone(),
        aud: worker_did.clone(),
        nbf: now - 10,
        exp: now + 60,
        nnc: Some("epoch:1:list".into()),
        att: vec![cap("mcp://srv/", "mcp/*")],
        fct: BTreeMap::new(),
        prf: vec![],
        sig: String::new(),
    };
    sign_token(&mut token, &root_key);

    let log = std::env::temp_dir().join(format!("wardline-list-{}.log", rand::random::<u64>()));
    let bed = start_mcp_bed(&root_did, None, None, &log).await;
    let client = reqwest::Client::new();

    // Allowed tools/list
    let rpc_list = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}});
    let env_ok = build_mcp_envelope(&worker_key, &worker_did, &token, &[], "srv", &rpc_list, "sess-list-ok");
    let resp_ok = client.post(format!("http://{}/mcp", bed.proxy_addr)).json(&env_ok).send().await.unwrap();
    assert_eq!(resp_ok.status(), 200);

    // Allowed tools/list emits exactly one allow receipt
    let (seq_ok, _) = bed.state.tracker.next("sess-list-ok");
    assert_eq!(seq_ok, 1, "allowed tools/list must emit exactly one receipt");

    // Contrast: denied tools/list (wrong server) DOES emit a deny receipt (seq advances to 1)
    let env_deny = build_mcp_envelope(&worker_key, &worker_did, &token, &[], "unknown_srv", &rpc_list, "sess-list-deny");
    let resp_deny = client.post(format!("http://{}/mcp", bed.proxy_addr)).json(&env_deny).send().await.unwrap();
    assert_eq!(resp_deny.status(), 400);
    let (seq_deny, _) = bed.state.tracker.next("sess-list-deny");
    assert_eq!(seq_deny, 1, "denied tools/list emitted 1 deny receipt");

    let _ = std::fs::remove_file(&log);
    let _ = std::fs::remove_dir_all(&bed.work_dir);
}

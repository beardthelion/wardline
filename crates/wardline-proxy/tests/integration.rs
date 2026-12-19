//! End-to-end integration tests: /invoke enforcement pipeline, SSRF egress guard, revocation
//! and epoch endpoints, receipt emission through a live spooler.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::Arc;

use serde_json::{json, Value};

use wardline_core::attenuation::{Capability, UcanToken};
use wardline_core::chain::{sign_pop_message, sign_token};
use wardline_core::keys::{did_for_signing_key, generate_signing_key};
use wardline_core::revocation::SignedRevocation;
use wardline_proxy::{now_secs, router, AppState};
use wardline_spool::server::serve_tcp;
use wardline_spool::Spooler;

use ed25519_dalek::SigningKey;

fn cap(with: &str, can: &str) -> Capability {
    Capability { with: with.into(), can: can.into(), nb: BTreeMap::new() }
}

fn cap_nb(with: &str, can: &str, nb: Value) -> Capability {
    let map = nb.as_object().unwrap().iter().map(|(k, v)| (k.clone(), v.clone())).collect();
    Capability { with: with.into(), can: can.into(), nb: map }
}

struct Fixture {
    root_key: SigningKey,
    leaf_key: SigningKey,
    root_did: String,
    worker_did: String,
    root: UcanToken,
    leaf: UcanToken,
}

fn build_fixture(root_caps: Vec<Capability>, leaf_caps: Vec<Capability>, ttl: u64) -> Fixture {
    let root_key = generate_signing_key();
    let leaf_key = generate_signing_key();
    let root_did = did_for_signing_key(&root_key);
    let worker_did = did_for_signing_key(&leaf_key);
    let now = now_secs();

    let mut root = UcanToken {
        ucv: "0.10.0".into(),
        iss: root_did.clone(),
        aud: worker_did.clone(),
        nbf: now - 10,
        exp: now + ttl,
        nnc: Some("epoch:14:550e8400-e29b-41d4-a716-446655440000".into()),
        att: root_caps,
        fct: BTreeMap::new(),
        prf: vec![],
        sig: String::new(),
    };
    sign_token(&mut root, &root_key);

    let mut leaf = UcanToken {
        ucv: "0.10.0".into(),
        iss: worker_did.clone(),
        aud: worker_did.clone(),
        nbf: now - 10,
        exp: now + ttl,
        nnc: Some("epoch:14:550e8400-e29b-41d4-a716-446655440000".into()),
        att: leaf_caps,
        fct: BTreeMap::new(),
        prf: vec![root.cid()],
        sig: String::new(),
    };
    sign_token(&mut leaf, &leaf_key);

    Fixture { root_key, leaf_key, root_did, worker_did, root, leaf }
}

struct TestBed {
    proxy_addr: SocketAddr,
    spool: Arc<Spooler>,
    spool_dir: std::path::PathBuf,
    #[allow(dead_code)]
    state: Arc<AppState>,
}

async fn start_bed(root_did: &str, operator_key: SigningKey) -> TestBed {
    start_bed_cfg(root_did, operator_key, false).await
}

async fn start_bed_cfg(root_did: &str, operator_key: SigningKey, net_allow_private: bool) -> TestBed {
    // spooler on an ephemeral port
    let spool_dir = std::env::temp_dir().join(format!("wardline-it-{}", rand::random::<u64>()));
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

    let mut app = AppState::new(
        vec![root_did.to_string()],
        operator_key,
        Some(spool_addr.to_string()),
    );
    app.net_allow_private = net_allow_private;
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
    TestBed { proxy_addr, spool, spool_dir, state }
}

fn invoke_body(fx: &Fixture, with: &str, can: &str, params: Value, session: &str) -> Value {
    let params_bytes = serde_json::to_vec(&params).unwrap();
    let body_hash = hex::encode(wardline_core::cidutil::sha256(&params_bytes));
    let ts = now_secs();
    let sig = sign_pop_message(&fx.leaf_key, "POST", with, &body_hash, ts);
    json!({
        "ucan_token": fx.leaf,
        "prf_tokens": [fx.root],
        "pop_signature": sig,
        "pop_timestamp": ts,
        "worker_did": fx.worker_did,
        "capability": { "with": with, "can": can },
        "params": params,
        "session_id": session,
    })
}

async fn post(client: &reqwest::Client, addr: SocketAddr, path: &str, body: Value) -> (u16, Value) {
    let resp = client
        .post(format!("http://{addr}{path}"))
        .json(&body)
        .send()
        .await
        .unwrap();
    let status = resp.status().as_u16();
    let json = resp.json().await.unwrap_or(json!({}));
    (status, json)
}

#[tokio::test]
async fn end_to_end_invoke_receipt_car_ans104() {
    let fx = build_fixture(
        vec![cap("fs://workspace/repo/", "fs/*")],
        vec![cap("fs://workspace/repo/src/", "fs/read")],
        100,
    );
    let bed = start_bed(&fx.root_did, generate_signing_key()).await;
    let client = reqwest::Client::new();

    let body = invoke_body(&fx, "fs://workspace/repo/src/lib.rs", "fs/read", json!({"path": "src/lib.rs"}), "sess-e2e");
    let (status, resp) = post(&client, bed.proxy_addr, "/invoke", body).await;
    assert_eq!(status, 200, "invoke failed: {resp}");
    assert_eq!(resp["seq"], 0);

    // second invocation links the chain
    let body = invoke_body(&fx, "fs://workspace/repo/src/main.rs", "fs/read", json!({"path": "src/main.rs"}), "sess-e2e");
    let (status, resp) = post(&client, bed.proxy_addr, "/invoke", body).await;
    assert_eq!(status, 200, "invoke failed: {resp}");
    assert_eq!(resp["seq"], 1);

    // give the spooler a moment to flush, then verify the CAR file
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let car_path = bed.spool_dir.join("sess-e2e.car");
    let car_bytes = std::fs::read(&car_path).expect("car file should exist");
    let parsed = wardline_spool::car::read_car(&car_bytes).unwrap();
    assert_eq!(parsed.blocks.len(), 2);
    assert_eq!(bed.spool.step_count("sess-e2e").await, 2);

    // finalize: dry-run ANS-104 packaging
    let item_id = bed.spool.finalize("sess-e2e").await.unwrap();
    assert_eq!(item_id.len(), 64);
    let item_bytes = std::fs::read(bed.spool_dir.join("sess-e2e.ans104")).unwrap();
    let item = wardline_spool::ans104::DataItem::parse(&item_bytes).unwrap();
    let tags: std::collections::HashMap<_, _> = item.tags.into_iter().collect();
    assert_eq!(tags.get("Protocol").unwrap(), "Wardline-Provenance-v1");
    assert_eq!(tags.get("Step-Count").unwrap(), "2");
    assert_eq!(tags.get("Content-Type").unwrap(), "application/vnd.ipld.car");
    // finalize rewrites the CAR rooted at the chain tip; bundled bytes match the rewritten file
    let final_car = std::fs::read(&car_path).unwrap();
    assert_eq!(item.data, final_car);
    assert!(final_car.len() >= car_bytes.len());

    // health endpoint reports spool connectivity
    let resp = client
        .get(format!("http://{}/health", bed.proxy_addr))
        .send()
        .await
        .unwrap()
        .json::<Value>()
        .await
        .unwrap();
    assert_eq!(resp["spool_connected"], true);

    let _ = std::fs::remove_dir_all(&bed.spool_dir);
}

#[tokio::test]
async fn ssrf_blocks_private_and_loopback_targets() {
    for (host, params) in [
        ("127.0.0.1", json!({"port": 9})),
        ("169.254.169.254", json!({"port": 80})),
        ("10.0.0.5", json!({"port": 80})),
    ] {
        let with = format!("net://http/{host}/");
        let fx = build_fixture(
            vec![cap(&with, "net/*")],
            vec![cap(&with, "net/get")],
            100,
        );
        let bed = start_bed(&fx.root_did, generate_signing_key()).await;
        let client = reqwest::Client::new();
        let body = invoke_body(&fx, &with, "net/get", params, "sess-ssrf");
        let (status, resp) = post(&client, bed.proxy_addr, "/invoke", body).await;
        assert_eq!(status, 403, "expected 403 for {host}, got {status}: {resp}");
        assert!(resp["error"].as_str().unwrap().contains("blocked") || resp["error"].as_str().unwrap().contains("dns"),
            "unexpected error message: {resp}");
        let _ = std::fs::remove_dir_all(&bed.spool_dir);
    }
}

#[tokio::test]
async fn revoke_endpoint_invalidates_leaf() {
    let fx = build_fixture(
        vec![cap("fs://workspace/repo/", "fs/*")],
        vec![cap("fs://workspace/repo/src/", "fs/read")],
        100,
    );
    let bed = start_bed(&fx.root_did, generate_signing_key()).await;
    let client = reqwest::Client::new();

    // root signs a revocation of the leaf cid
    let mut rev = SignedRevocation {
        iss: fx.root_did.clone(),
        revoke_cid: fx.leaf.cid(),
        reason: "key compromise".into(),
        ts: now_secs(),
        sig: String::new(),
    };
    rev.sign(&fx.root_key);
    let body = json!({
        "revocation": rev,
        "target_token": fx.leaf,
        "prf_tokens": [fx.root],
    });
    let (status, resp) = post(&client, bed.proxy_addr, "/revoke", body).await;
    assert_eq!(status, 200, "revoke failed: {resp}");

    // subsequent invocations with the revoked leaf are rejected
    let body = invoke_body(&fx, "fs://workspace/repo/src/x.rs", "fs/read", json!({}), "sess-rev");
    let (status, _) = post(&client, bed.proxy_addr, "/invoke", body).await;
    assert_eq!(status, 403);
    let _ = std::fs::remove_dir_all(&bed.spool_dir);
}

#[tokio::test]
async fn unauthorized_revocation_rejected() {
    let fx = build_fixture(
        vec![cap("fs://workspace/repo/", "fs/*")],
        vec![cap("fs://workspace/repo/src/", "fs/read")],
        100,
    );
    let bed = start_bed(&fx.root_did, generate_signing_key()).await;
    let client = reqwest::Client::new();

    let stray = generate_signing_key();
    let mut rev = SignedRevocation {
        iss: did_for_signing_key(&stray),
        revoke_cid: fx.leaf.cid(),
        reason: "malicious".into(),
        ts: now_secs(),
        sig: String::new(),
    };
    rev.sign(&stray);
    let body = json!({
        "revocation": rev,
        "target_token": fx.leaf,
        "prf_tokens": [fx.root],
    });
    let (status, _) = post(&client, bed.proxy_addr, "/revoke", body).await;
    assert_eq!(status, 403);

    // token still works
    let body = invoke_body(&fx, "fs://workspace/repo/src/x.rs", "fs/read", json!({}), "sess-ok");
    let (status, _) = post(&client, bed.proxy_addr, "/invoke", body).await;
    assert_eq!(status, 200);
    let _ = std::fs::remove_dir_all(&bed.spool_dir);
}

#[tokio::test]
async fn epoch_bump_invalidates_old_epoch_tokens() {
    let fx = build_fixture(
        vec![cap("fs://workspace/repo/", "fs/*")],
        vec![cap("fs://workspace/repo/src/", "fs/read")],
        100,
    );
    let bed = start_bed(&fx.root_did, generate_signing_key()).await;
    let client = reqwest::Client::new();

    // operator bumps its epoch watermark to 15 via a signed epoch update
    let mut update = wardline_core::revocation::SignedEpochUpdate {
        iss: fx.root_did.clone(),
        target_did: fx.root_did.clone(),
        min_epoch: 15,
        ts: now_secs(),
        sig: String::new(),
    };
    update.sign(&fx.root_key);
    let (status, resp) = post(&client, bed.proxy_addr, "/epoch", serde_json::to_value(&update).unwrap()).await;
    assert_eq!(status, 200, "epoch failed: {resp}");

    // leaf carries nnc epoch:14 -> now invalid
    let body = invoke_body(&fx, "fs://workspace/repo/src/x.rs", "fs/read", json!({}), "sess-epoch");
    let (status, _) = post(&client, bed.proxy_addr, "/invoke", body).await;
    assert_eq!(status, 403);
    let _ = std::fs::remove_dir_all(&bed.spool_dir);
}

#[tokio::test]
async fn expired_token_and_bad_pop_rejected() {
    let fx = build_fixture(
        vec![cap("fs://workspace/repo/", "fs/*")],
        vec![cap("fs://workspace/repo/src/", "fs/read")],
        100,
    );
    let bed = start_bed(&fx.root_did, generate_signing_key()).await;
    let client = reqwest::Client::new();

    // bad pop signature (signed over wrong resource)
    let params = json!({});
    let body_hash = hex::encode(wardline_core::cidutil::sha256(&serde_json::to_vec(&params).unwrap()));
    let ts = now_secs();
    let sig = sign_pop_message(&fx.leaf_key, "POST", "fs://workspace/repo/src/OTHER.rs", &body_hash, ts);
    let body = json!({
        "ucan_token": fx.leaf,
        "prf_tokens": [fx.root],
        "pop_signature": sig,
        "pop_timestamp": ts,
        "worker_did": fx.worker_did,
        "capability": { "with": "fs://workspace/repo/src/x.rs", "can": "fs/read" },
        "params": params,
        "session_id": "sess-badpop",
    });
    let (status, _) = post(&client, bed.proxy_addr, "/invoke", body).await;
    assert_eq!(status, 401);

    // expired token: rebuild fixture with ttl in the past
    let fx2 = build_fixture(
        vec![cap("fs://workspace/repo/", "fs/*")],
        vec![cap("fs://workspace/repo/src/", "fs/read")],
        0, // exp == now + 0 -> already expired at check time (now >= exp)
    );
    let body = invoke_body(&fx2, "fs://workspace/repo/src/x.rs", "fs/read", json!({}), "sess-exp");
    let (status, resp) = post(&client, bed.proxy_addr, "/invoke", body).await;
    assert_eq!(status, 400, "expired token should be 400: {resp}");
    let _ = std::fs::remove_dir_all(&bed.spool_dir);
}

#[tokio::test]
async fn traversal_and_capability_escalation_rejected() {
    let fx = build_fixture(
        vec![cap("fs://workspace/repo/", "fs/*")],
        vec![cap("fs://workspace/repo/src/", "fs/read")],
        100,
    );
    let bed = start_bed(&fx.root_did, generate_signing_key()).await;
    let client = reqwest::Client::new();

    // traversal attempt
    let body = invoke_body(&fx, "fs://workspace/repo/src/../../.env", "fs/read", json!({}), "sess-trav");
    let (status, _) = post(&client, bed.proxy_addr, "/invoke", body).await;
    assert!(status == 400 || status == 403);

    // out-of-scope path (not a subpath of granted src/)
    let body = invoke_body(&fx, "fs://workspace/repo/secrets/key.pem", "fs/read", json!({}), "sess-esc");
    let (status, _) = post(&client, bed.proxy_addr, "/invoke", body).await;
    assert_eq!(status, 403);

    // write when only read granted
    let body = invoke_body(&fx, "fs://workspace/repo/src/x.rs", "fs/write", json!({}), "sess-esc2");
    let (status, _) = post(&client, bed.proxy_addr, "/invoke", body).await;
    assert_eq!(status, 403);
    let _ = std::fs::remove_dir_all(&bed.spool_dir);
}

#[tokio::test]
async fn unauthorized_epoch_update_rejected() {
    let fx = build_fixture(
        vec![cap("fs://workspace/repo/", "fs/*")],
        vec![cap("fs://workspace/repo/src/", "fs/read")],
        100,
    );
    let bed = start_bed(&fx.root_did, generate_signing_key()).await;
    let client = reqwest::Client::new();

    // unrelated signer, valid self-signature, not pinned -> 403
    let stray = generate_signing_key();
    let stray_did = did_for_signing_key(&stray);
    let mut update = wardline_core::revocation::SignedEpochUpdate {
        iss: stray_did.clone(),
        target_did: fx.root_did.clone(),
        min_epoch: 99,
        ts: now_secs(),
        sig: String::new(),
    };
    update.sign(&stray);
    let (status, _) = post(&client, bed.proxy_addr, "/epoch", serde_json::to_value(&update).unwrap()).await;
    assert_eq!(status, 403);

    // forged signature -> 401
    let mut forged = wardline_core::revocation::SignedEpochUpdate {
        iss: fx.root_did.clone(),
        target_did: fx.root_did.clone(),
        min_epoch: 99,
        ts: now_secs(),
        sig: String::new(),
    };
    forged.sign(&stray); // signed by the wrong key
    let (status, _) = post(&client, bed.proxy_addr, "/epoch", serde_json::to_value(&forged).unwrap()).await;
    assert_eq!(status, 401);

    // stale timestamp -> 401
    let mut stale = wardline_core::revocation::SignedEpochUpdate {
        iss: fx.root_did.clone(),
        target_did: fx.root_did.clone(),
        min_epoch: 99,
        ts: now_secs() - 3600,
        sig: String::new(),
    };
    stale.sign(&fx.root_key);
    let (status, _) = post(&client, bed.proxy_addr, "/epoch", serde_json::to_value(&stale).unwrap()).await;
    assert_eq!(status, 401);

    // valid bump to 15 succeeds, monotone downgrade after that is rejected
    let mut ok = wardline_core::revocation::SignedEpochUpdate {
        iss: fx.root_did.clone(),
        target_did: fx.root_did.clone(),
        min_epoch: 15,
        ts: now_secs(),
        sig: String::new(),
    };
    ok.sign(&fx.root_key);
    let (status, _) = post(&client, bed.proxy_addr, "/epoch", serde_json::to_value(&ok).unwrap()).await;
    assert_eq!(status, 200);
    let mut downgrade = wardline_core::revocation::SignedEpochUpdate {
        iss: fx.root_did.clone(),
        target_did: fx.root_did.clone(),
        min_epoch: 14,
        ts: now_secs(),
        sig: String::new(),
    };
    downgrade.sign(&fx.root_key);
    let (status, _) = post(&client, bed.proxy_addr, "/epoch", serde_json::to_value(&downgrade).unwrap()).await;
    assert_eq!(status, 403);
    let _ = std::fs::remove_dir_all(&bed.spool_dir);
}

#[tokio::test]
async fn runtime_caveat_enforcement_on_invoke() {
    // fs caveats: allow_ext + deny_glob + max_bytes
    let fx = build_fixture(
        vec![cap("fs://workspace/repo/", "fs/*")],
        vec![cap_nb("fs://workspace/repo/src/", "fs/*", json!({
            "allow_ext": ["rs"],
            "deny_glob": ["**/.env*", "**/secrets/**"],
            "max_bytes": 16,
        }))],
        100,
    );
    let bed = start_bed(&fx.root_did, generate_signing_key()).await;
    let client = reqwest::Client::new();

    // allowed: .rs file, small content, non-denied path
    let body = invoke_body(&fx, "fs://workspace/repo/src/main.rs", "fs/write", json!({"path": "src/main.rs", "content": "fn main(){}"}), "sess-cav");
    let (status, resp) = post(&client, bed.proxy_addr, "/invoke", body).await;
    assert_eq!(status, 200, "should be allowed: {resp}");

    // allow_ext violation
    let body = invoke_body(&fx, "fs://workspace/repo/src/evil.sh", "fs/write", json!({"path": "src/evil.sh", "content": "x"}), "sess-cav");
    let (status, _) = post(&client, bed.proxy_addr, "/invoke", body).await;
    assert_eq!(status, 403);

    // deny_glob violation
    let body = invoke_body(&fx, "fs://workspace/repo/src/.env", "fs/write", json!({"path": "src/.env", "content": "x"}), "sess-cav");
    let (status, _) = post(&client, bed.proxy_addr, "/invoke", body).await;
    assert_eq!(status, 403);

    // max_bytes violation
    let body = invoke_body(&fx, "fs://workspace/repo/src/big.rs", "fs/write", json!({"path": "src/big.rs", "content": "this content is definitely longer than sixteen bytes"}), "sess-cav");
    let (status, _) = post(&client, bed.proxy_addr, "/invoke", body).await;
    assert_eq!(status, 403);
    let _ = std::fs::remove_dir_all(&bed.spool_dir);
}

#[tokio::test]
async fn git_caveat_enforcement_on_invoke() {
    let fx = build_fixture(
        vec![cap("git://github.com/o/r", "git/*")],
        vec![cap_nb("git://github.com/o/r", "git/push", json!({
            "branch_prefix": "agent-fix/",
            "no_force": true,
            "require_signed": true,
        }))],
        100,
    );
    let bed = start_bed(&fx.root_did, generate_signing_key()).await;
    let client = reqwest::Client::new();

    let ok = invoke_body(&fx, "git://github.com/o/r", "git/push", json!({"branch": "agent-fix/issue-418"}), "sess-git");
    let (status, resp) = post(&client, bed.proxy_addr, "/invoke", ok).await;
    assert_eq!(status, 200, "should be allowed: {resp}");

    let bad_branch = invoke_body(&fx, "git://github.com/o/r", "git/push", json!({"branch": "main"}), "sess-git");
    let (status, _) = post(&client, bed.proxy_addr, "/invoke", bad_branch).await;
    assert_eq!(status, 403);

    let force = invoke_body(&fx, "git://github.com/o/r", "git/push", json!({"branch": "agent-fix/x", "force": true}), "sess-git");
    let (status, _) = post(&client, bed.proxy_addr, "/invoke", force).await;
    assert_eq!(status, 403);

    let unsigned = invoke_body(&fx, "git://github.com/o/r", "git/push", json!({"branch": "agent-fix/x", "signed": false}), "sess-git");
    let (status, _) = post(&client, bed.proxy_addr, "/invoke", unsigned).await;
    assert_eq!(status, 403);
    let _ = std::fs::remove_dir_all(&bed.spool_dir);
}

#[tokio::test]
async fn net_userinfo_smuggling_rejected() {
    // token is legitimately granted net/https on api.github.com, but the invocation URI
    // attempts userinfo smuggling toward a loopback target
    let fx = build_fixture(
        vec![cap("net://https/api.github.com/", "net/*")],
        vec![cap("net://https/api.github.com/", "net/get")],
        100,
    );
    let bed = start_bed(&fx.root_did, generate_signing_key()).await;
    let client = reqwest::Client::new();

    let smuggled = "net://https/api.github.com@127.0.0.1/";
    let params = json!({});
    let body_hash = hex::encode(wardline_core::cidutil::sha256(&serde_json::to_vec(&params).unwrap()));
    let ts = now_secs();
    let sig = sign_pop_message(&fx.leaf_key, "POST", smuggled, &body_hash, ts);
    let body = json!({
        "ucan_token": fx.leaf,
        "prf_tokens": [fx.root],
        "pop_signature": sig,
        "pop_timestamp": ts,
        "worker_did": fx.worker_did,
        "capability": { "with": smuggled, "can": "net/get" },
        "params": params,
        "session_id": "sess-smuggle",
    });
    let (status, resp) = post(&client, bed.proxy_addr, "/invoke", body).await;
    assert!(status == 400 || status == 403, "smuggling must be rejected, got {status}: {resp}");
    let _ = std::fs::remove_dir_all(&bed.spool_dir);
}

#[tokio::test]
async fn receipts_are_proxy_signed_and_verifiable() {
    let operator_key = generate_signing_key();
    let operator_did = did_for_signing_key(&operator_key);
    let fx = build_fixture(
        vec![cap("fs://workspace/repo/", "fs/*")],
        vec![cap("fs://workspace/repo/src/", "fs/read")],
        100,
    );
    let bed = start_bed(&fx.root_did, operator_key).await;
    let client = reqwest::Client::new();

    let body = invoke_body(&fx, "fs://workspace/repo/src/lib.rs", "fs/read", json!({"path": "src/lib.rs"}), "sess-sig");
    let (status, _) = post(&client, bed.proxy_addr, "/invoke", body).await;
    assert_eq!(status, 200);
    let body = invoke_body(&fx, "fs://workspace/repo/src/main.rs", "fs/read", json!({"path": "src/main.rs"}), "sess-sig");
    let (status, _) = post(&client, bed.proxy_addr, "/invoke", body).await;
    assert_eq!(status, 200);

    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let car_bytes = std::fs::read(bed.spool_dir.join("sess-sig.car")).unwrap();
    let parsed = wardline_spool::car::read_car(&car_bytes).unwrap();
    assert_eq!(parsed.blocks.len(), 2);

    // every block is a fully-signed receipt signed by the proxy operator key
    let mut prev = String::new();
    for blk in &parsed.blocks {
        let receipt: wardline_spool::ToolReceipt = serde_json::from_slice(&blk.block).unwrap();
        assert_eq!(receipt.signer_did, operator_did);
        assert_eq!(receipt.prev_cid, prev);
        assert!(!receipt.sig.is_empty());
        wardline_core::chain::verify_did_signature(&operator_did, &receipt.canonical_bytes(), &receipt.sig).unwrap();
        prev = receipt.cid_string();
    }
    let _ = std::fs::remove_dir_all(&bed.spool_dir);
}

// ---------- MCP gateway tests ----------

/// spawn a mock upstream MCP JSON-RPC server on loopback, returning its address
async fn spawn_mock_mcp(response: Value) -> SocketAddr {
    use axum::extract::State as AxumState;
    use axum::routing::post;
    use axum::Json;
    async fn handler(AxumState(resp): AxumState<Value>, Json(_body): Json<Value>) -> Json<Value> {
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

struct McpBed {
    proxy_addr: SocketAddr,
    spool_dir: std::path::PathBuf,
    #[allow(dead_code)]
    state: Arc<AppState>,
}

async fn start_mcp_bed(root_did: &str, upstream_url: &str, note_sync: bool) -> McpBed {
    let spool_dir = std::env::temp_dir().join(format!("wardline-mcp-{}", rand::random::<u64>()));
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
    let mut servers = std::collections::HashMap::new();
    servers.insert("server-a".to_string(), upstream_url.to_string());
    servers.insert("server-b".to_string(), upstream_url.to_string());
    let state = Arc::new(
        AppState::new(vec![root_did.to_string()], generate_signing_key(), Some(spool_addr.to_string()))
            .with_mcp_servers(servers, true), // loopback upstreams in tests only
    );
    if note_sync {
        state.store.note_sync(now_secs());
    }
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy_addr = listener.local_addr().unwrap();
    {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            axum::serve(listener, router(state)).await.unwrap();
        });
    }
    McpBed { proxy_addr, spool_dir, state }
}

fn mcp_body(fx: &Fixture, server: &str, tool: &str, rpc: Value, session: &str) -> Value {
    let resource = format!("mcp://{server}/{tool}");
    let rpc_bytes = serde_json::to_vec(&rpc).unwrap();
    let body_hash = hex::encode(wardline_core::cidutil::sha256(&rpc_bytes));
    let ts = now_secs();
    let sig = sign_pop_message(&fx.leaf_key, "POST", &resource, &body_hash, ts);
    json!({
        "auth": {
            "ucan_token": fx.leaf,
            "prf_tokens": [fx.root],
            "pop_signature": sig,
            "pop_timestamp": ts,
            "worker_did": fx.worker_did,
            "session_id": session,
        },
        "server": server,
        "rpc": rpc,
    })
}

fn rpc_call(tool: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": tool, "arguments": {}}})
}

#[tokio::test]
async fn mcp_end_to_end_tools_call_with_receipt() {
    let upstream_response = json!({"jsonrpc": "2.0", "id": 1, "result": {"content": [{"type": "text", "text": "issue list"}]}});
    let upstream = spawn_mock_mcp(upstream_response.clone()).await;
    let upstream_url = format!("http://{upstream}/mcp");

    let fx = build_fixture(
        vec![cap("mcp://server-a/", "mcp/*")],
        vec![cap_nb("mcp://server-a/issues", "mcp/call", json!({"tool_names": ["issues"]}))],
        100,
    );
    let bed = start_mcp_bed(&fx.root_did, &upstream_url, true).await;
    let client = reqwest::Client::new();

    let body = mcp_body(&fx, "server-a", "issues", rpc_call("issues"), "sess-mcp");
    let (status, resp) = post(&client, bed.proxy_addr, "/mcp", body).await;
    assert_eq!(status, 200, "mcp call failed: {resp}");
    assert_eq!(resp["result"]["content"][0]["text"], "issue list");

    // receipt emitted and chained
    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let car_bytes = std::fs::read(bed.spool_dir.join("sess-mcp.car")).expect("car file should exist");
    let parsed = wardline_spool::car::read_car(&car_bytes).unwrap();
    assert_eq!(parsed.blocks.len(), 1);
    let _ = std::fs::remove_dir_all(&bed.spool_dir);
}

#[tokio::test]
async fn mcp_confused_deputy_rejected() {
    let upstream = spawn_mock_mcp(json!({"jsonrpc":"2.0","id":1,"result":{}})).await;
    let upstream_url = format!("http://{upstream}/mcp");

    // token grants server-a / tool-a only
    let fx = build_fixture(
        vec![cap("mcp://server-a/", "mcp/*")],
        vec![cap("mcp://server-a/tool-a", "mcp/call")],
        100,
    );
    let bed = start_mcp_bed(&fx.root_did, &upstream_url, true).await;
    let client = reqwest::Client::new();

    // legitimate call works
    let body = mcp_body(&fx, "server-a", "tool-a", rpc_call("tool-a"), "sess-dep");
    let (status, resp) = post(&client, bed.proxy_addr, "/mcp", body).await;
    assert_eq!(status, 200, "legitimate call should pass: {resp}");

    // replayed against server-b with a fresh pop for the server-b resource -> 403
    let body = mcp_body(&fx, "server-b", "tool-a", rpc_call("tool-a"), "sess-dep");
    let (status, _) = post(&client, bed.proxy_addr, "/mcp", body).await;
    assert_eq!(status, 403);

    // replayed against tool-b on the same server -> 403
    let body = mcp_body(&fx, "server-a", "tool-b", rpc_call("tool-b"), "sess-dep");
    let (status, _) = post(&client, bed.proxy_addr, "/mcp", body).await;
    assert_eq!(status, 403);
    let _ = std::fs::remove_dir_all(&bed.spool_dir);
}

#[tokio::test]
async fn mcp_tool_names_caveat_enforced_at_runtime() {
    let upstream = spawn_mock_mcp(json!({"jsonrpc":"2.0","id":1,"result":{}})).await;
    let upstream_url = format!("http://{upstream}/mcp");

    // leaf capability covers the whole server but tool_names narrows to a single tool
    let fx = build_fixture(
        vec![cap("mcp://server-a/", "mcp/*")],
        vec![cap_nb("mcp://server-a/", "mcp/call", json!({"tool_names": ["safe_tool"]}))],
        100,
    );
    let bed = start_mcp_bed(&fx.root_did, &upstream_url, true).await;
    let client = reqwest::Client::new();

    let body = mcp_body(&fx, "server-a", "safe_tool", rpc_call("safe_tool"), "sess-tn");
    let (status, resp) = post(&client, bed.proxy_addr, "/mcp", body).await;
    assert_eq!(status, 200, "allowlisted tool should pass: {resp}");

    let body = mcp_body(&fx, "server-a", "dangerous_tool", rpc_call("dangerous_tool"), "sess-tn");
    let (status, _) = post(&client, bed.proxy_addr, "/mcp", body).await;
    assert_eq!(status, 403);
    let _ = std::fs::remove_dir_all(&bed.spool_dir);
}

#[tokio::test]
async fn tool_names_escalation_across_chain_rejected() {
    // mid delegates tool_names ["a"]; leaf tries to widen to ["a", "b"]
    let root_key = generate_signing_key();
    let mid_key = generate_signing_key();
    let leaf_key = generate_signing_key();
    let root_did = did_for_signing_key(&root_key);
    let mid_did = did_for_signing_key(&mid_key);
    let leaf_did = did_for_signing_key(&leaf_key);
    let now = now_secs();

    let mut root = UcanToken {
        ucv: "0.10.0".into(), iss: root_did.clone(), aud: mid_did.clone(),
        nbf: now - 10, exp: now + 100, nnc: None,
        att: vec![cap("mcp://server-a/", "mcp/*")],
        fct: BTreeMap::new(), prf: vec![], sig: String::new(),
    };
    sign_token(&mut root, &root_key);

    let mut mid = UcanToken {
        ucv: "0.10.0".into(), iss: mid_did.clone(), aud: leaf_did.clone(),
        nbf: now - 10, exp: now + 100, nnc: None,
        att: vec![cap_nb("mcp://server-a/", "mcp/call", json!({"tool_names": ["a"]}))],
        fct: BTreeMap::new(), prf: vec![root.cid()], sig: String::new(),
    };
    sign_token(&mut mid, &mid_key);

    let mut leaf = UcanToken {
        ucv: "0.10.0".into(), iss: leaf_did.clone(), aud: leaf_did.clone(),
        nbf: now - 10, exp: now + 100, nnc: None,
        att: vec![cap_nb("mcp://server-a/", "mcp/call", json!({"tool_names": ["a", "b"]}))],
        fct: BTreeMap::new(), prf: vec![mid.cid()], sig: String::new(),
    };
    sign_token(&mut leaf, &leaf_key);

    let upstream = spawn_mock_mcp(json!({"jsonrpc":"2.0","id":1,"result":{}})).await;
    let upstream_url = format!("http://{upstream}/mcp");
    let bed = start_mcp_bed(&root_did, &upstream_url, true).await;
    let client = reqwest::Client::new();

    let fx = Fixture {
        root_key, leaf_key, root_did, worker_did: leaf_did, root, leaf,
    };
    // chain verification must reject the widened allowlist regardless of the call
    let mut body = mcp_body(&fx, "server-a", "a", rpc_call("a"), "sess-esc-chain");
    // mid token must be in the proof bundle for chain resolution
    body["auth"]["prf_tokens"] = json!([fx.root, serde_json::to_value(&mid).unwrap()]);
    let (status, _) = post(&client, bed.proxy_addr, "/mcp", body).await;
    assert_eq!(status, 400);
    let _ = std::fs::remove_dir_all(&bed.spool_dir);
}

#[tokio::test]
async fn mcp_fail_closed_on_epoch_revocation_and_stale_crl() {
    let upstream = spawn_mock_mcp(json!({"jsonrpc":"2.0","id":1,"result":{}})).await;
    let upstream_url = format!("http://{upstream}/mcp");

    // epoch revocation: token carries epoch:14 but watermark bumped to 15
    let fx = build_fixture(
        vec![cap("mcp://server-a/", "mcp/*")],
        vec![cap("mcp://server-a/tool-a", "mcp/call")],
        100,
    );
    let bed = start_mcp_bed(&fx.root_did, &upstream_url, true).await;
    bed.state.store.bump_epoch(&fx.root_did, 15).unwrap();
    let client = reqwest::Client::new();
    let body = mcp_body(&fx, "server-a", "tool-a", rpc_call("tool-a"), "sess-epoch-mcp");
    let (status, _) = post(&client, bed.proxy_addr, "/mcp", body).await;
    assert_eq!(status, 403, "stale epoch token must be rejected on /mcp");

    // stale CRL fail-closed: long TTL token, sync never noted
    let fx2 = build_fixture(
        vec![cap("mcp://server-a/", "mcp/*")],
        vec![cap("mcp://server-a/tool-a", "mcp/call")],
        300, // ttl > 120 -> requires fresh CRL sync
    );
    let bed2 = start_mcp_bed(&fx2.root_did, &upstream_url, false).await; // no note_sync
    let body = mcp_body(&fx2, "server-a", "tool-a", rpc_call("tool-a"), "sess-stale-mcp");
    let (status, _) = post(&client, bed2.proxy_addr, "/mcp", body).await;
    assert_eq!(status, 503, "stale CRL must fail closed on /mcp");
    let _ = std::fs::remove_dir_all(&bed.spool_dir);
    let _ = std::fs::remove_dir_all(&bed2.spool_dir);
}

#[tokio::test]
async fn net_post_private_ip_and_smuggling_rejected() {
    // net/post against loopback: blocked even though granted
    let fx = build_fixture(
        vec![cap("net://http/127.0.0.1/", "net/*")],
        vec![cap("net://http/127.0.0.1/", "net/post")],
        100,
    );
    let bed = start_bed(&fx.root_did, generate_signing_key()).await;
    let client = reqwest::Client::new();
    let body = invoke_body(
        &fx,
        "net://http/127.0.0.1/",
        "net/post",
        json!({"port": 9, "headers": {"content-type": "application/json"}, "body": "{\"x\":1}"}),
        "sess-post",
    );
    let (status, resp) = post(&client, bed.proxy_addr, "/invoke", body).await;
    assert_eq!(status, 403, "net/post to loopback must be blocked: {resp}");

    // metadata endpoint with post
    let fx2 = build_fixture(
        vec![cap("net://http/169.254.169.254/", "net/*")],
        vec![cap("net://http/169.254.169.254/", "net/post")],
        100,
    );
    let body = invoke_body(&fx2, "net://http/169.254.169.254/", "net/post", json!({"body": "x"}), "sess-post2");
    let (status, _) = post(&client, bed.proxy_addr, "/invoke", body).await;
    assert_eq!(status, 403);

    // userinfo smuggling in a post capability is rejected before any network activity
    let fx3 = build_fixture(
        vec![cap("net://http/example.com/", "net/*")],
        vec![cap("net://http/example.com/", "net/post")],
        100,
    );
    let smuggled = "net://http/example.com@127.0.0.1/";
    let params = json!({"body": "x"});
    let body_hash = hex::encode(wardline_core::cidutil::sha256(&serde_json::to_vec(&params).unwrap()));
    let ts = now_secs();
    let sig = sign_pop_message(&fx3.leaf_key, "POST", smuggled, &body_hash, ts);
    let body = json!({
        "ucan_token": fx3.leaf,
        "prf_tokens": [fx3.root],
        "pop_signature": sig,
        "pop_timestamp": ts,
        "worker_did": fx3.worker_did,
        "capability": { "with": smuggled, "can": "net/post" },
        "params": params,
        "session_id": "sess-smuggle-post",
    });
    let (status, _) = post(&client, bed.proxy_addr, "/invoke", body).await;
    assert!(status == 400 || status == 403, "smuggled post must be rejected");
    let _ = std::fs::remove_dir_all(&bed.spool_dir);
}

#[tokio::test]
async fn mcp_list_skips_tool_names_caveat() {
    let upstream = spawn_mock_mcp(json!({"jsonrpc":"2.0","id":1,"result":{"tools":[{"name":"issues"}]}})).await;
    let upstream_url = format!("http://{upstream}/mcp");

    // whole-server grant narrowed by tool_names: listing is not a tool call, so it must pass
    let fx = build_fixture(
        vec![cap("mcp://server-a/", "mcp/*")],
        vec![cap_nb("mcp://server-a/", "mcp/*", json!({"tool_names": ["issues"]}))],
        100,
    );
    let bed = start_mcp_bed(&fx.root_did, &upstream_url, true).await;
    let client = reqwest::Client::new();

    // tools/list: no params.name exists, the caveat must not apply -> 200
    let list_rpc = json!({"jsonrpc": "2.0", "id": 1, "method": "tools/list"});
    let body = mcp_body(&fx, "server-a", "", list_rpc, "sess-list-tn");
    let (status, resp) = post(&client, bed.proxy_addr, "/mcp", body).await;
    assert_eq!(status, 200, "tools/list must not be gated by tool_names: {resp}");

    // tools/call for the allowlisted tool -> 200
    let body = mcp_body(&fx, "server-a", "issues", rpc_call("issues"), "sess-list-tn");
    let (status, resp) = post(&client, bed.proxy_addr, "/mcp", body).await;
    assert_eq!(status, 200, "allowlisted tool call should pass: {resp}");

    // tools/call for a non-allowlisted tool -> 403
    let body = mcp_body(&fx, "server-a", "delete_repo", rpc_call("delete_repo"), "sess-list-tn");
    let (status, _) = post(&client, bed.proxy_addr, "/mcp", body).await;
    assert_eq!(status, 403);
    let _ = std::fs::remove_dir_all(&bed.spool_dir);
}

// ---------- net/post happy path ----------

/// (method, path, headers, body) of one captured upstream request
type CapturedRequest = (String, String, Vec<(String, String)>, Vec<u8>);

#[derive(Clone, Default)]
struct Capture {
    requests: Arc<std::sync::Mutex<Vec<CapturedRequest>>>,
}

/// spawn a mock HTTP server that records requests and answers by path:
/// `/binary` invalid utf8, `/big` 4 KiB of 'A', anything else small utf8 json
async fn spawn_capture_server() -> (SocketAddr, Capture) {
    use axum::extract::State as AxumState;
    use axum::routing::any;

    async fn handler(AxumState(cap): AxumState<Capture>, req: axum::extract::Request) -> Vec<u8> {
        let method = req.method().to_string();
        let path = req.uri().path().to_string();
        let headers: Vec<(String, String)> = req
            .headers()
            .iter()
            .map(|(k, v)| (k.as_str().to_string(), v.to_str().unwrap_or("").to_string()))
            .collect();
        let body = axum::body::to_bytes(req.into_body(), 1 << 20)
            .await
            .map(|b| b.to_vec())
            .unwrap_or_default();
        cap.requests.lock().unwrap().push((method, path.clone(), headers, body));
        match path.as_str() {
            "/binary" => vec![0xff, 0x00, 0xfe, 0x01],
            "/big" => vec![b'A'; 4096],
            _ => b"{\"ok\":true}".to_vec(),
        }
    }

    let cap = Capture::default();
    let app = axum::Router::new().route("/{*path}", any(handler)).route("/", any(handler)).with_state(cap.clone());
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        axum::serve(listener, app).await.unwrap();
    });
    (addr, cap)
}

#[tokio::test]
async fn net_post_happy_path_forwards_and_decodes() {
    let (upstream, capture) = spawn_capture_server().await;
    let port = upstream.port();

    // capability pins exact host+port; max_resp_kb 1 -> 1024-byte streaming ceiling
    let with = format!("net://http/127.0.0.1:{port}/");
    let fx = build_fixture(
        vec![cap(&with, "net/*")],
        vec![cap_nb(&with, "net/post", json!({"max_resp_kb": 1}))],
        100,
    );
    let bed = start_bed_cfg(&fx.root_did, generate_signing_key(), true).await; // loopback upstream, test-only
    let client = reqwest::Client::new();

    // 1. utf8 POST: method, body and allowlisted headers forwarded; hostile headers stripped
    let params = json!({
        "path": "submit",
        "headers": {
            "content-type": "application/json",
            "x-custom-trace": "trace-123",
            "host": "evil.example.com",
            "connection": "x-strip-marker",
            "proxy-authorization": "Basic c2VjcmV0",
        },
        "body": "{\"x\":1}",
    });
    let body = invoke_body(&fx, &with, "net/post", params, "sess-net-happy");
    let (status, resp) = post(&client, bed.proxy_addr, "/invoke", body).await;
    assert_eq!(status, 200, "net/post failed: {resp}");
    assert_eq!(resp["output"]["status"], 200);
    assert_eq!(resp["output"]["body"], "{\"ok\":true}");
    assert!(resp["output"].get("body_b64").is_none(), "utf8 response must decode as body");
    assert_eq!(resp["output"]["truncated"], false);

    {
        let reqs = capture.requests.lock().unwrap();
        assert_eq!(reqs.len(), 1);
        let (method, path, headers, body) = &reqs[0];
        assert_eq!(method, "POST");
        assert_eq!(path, "/submit");
        assert_eq!(body, b"{\"x\":1}");
        let find = |name: &str| headers.iter().find(|(k, _)| k == name).map(|(_, v)| v.clone());
        assert_eq!(find("x-custom-trace").as_deref(), Some("trace-123"));
        assert!(find("content-type").unwrap().contains("application/json"));
        // hop-by-hop / disallowed headers never reach the upstream
        assert!(!find("host").unwrap().contains("evil.example.com"), "host override must be stripped");
        assert!(find("proxy-authorization").is_none(), "proxy-authorization must be stripped");
        assert!(
            !headers.iter().any(|(_, v)| v.contains("x-strip-marker")),
            "connection override must be stripped"
        );
    }

    // 2. binary response -> body_b64, no utf8 body
    let body = invoke_body(&fx, &with, "net/post", json!({"path": "binary", "body": "x"}), "sess-net-happy");
    let (status, resp) = post(&client, bed.proxy_addr, "/invoke", body).await;
    assert_eq!(status, 200, "binary post failed: {resp}");
    assert_eq!(resp["output"]["body"], Value::Null);
    let b64 = resp["output"]["body_b64"].as_str().expect("binary response must be body_b64");
    use base64::Engine;
    let raw = base64::engine::general_purpose::STANDARD.decode(b64).unwrap();
    assert_eq!(raw, vec![0xff, 0x00, 0xfe, 0x01]);

    // 3. oversized response -> truncated at max_resp_kb * 1024
    let body = invoke_body(&fx, &with, "net/post", json!({"path": "big", "body": "x"}), "sess-net-happy");
    let (status, resp) = post(&client, bed.proxy_addr, "/invoke", body).await;
    assert_eq!(status, 200, "oversized post failed: {resp}");
    assert_eq!(resp["output"]["truncated"], true);
    assert_eq!(resp["output"]["body_len"], 1024);
    assert_eq!(resp["output"]["body"].as_str().unwrap().len(), 1024);

    let _ = std::fs::remove_dir_all(&bed.spool_dir);
}

#[tokio::test]
async fn denials_are_recorded_as_signed_receipts() {
    let operator_key = generate_signing_key();
    let operator_did = did_for_signing_key(&operator_key);
    let fx = build_fixture(
        vec![cap("fs://workspace/repo/", "fs/*")],
        vec![cap("fs://workspace/repo/src/", "fs/read")],
        100,
    );
    let bed = start_bed(&fx.root_did, operator_key).await;
    let client = reqwest::Client::new();

    // allowed read, then an escalation attempt (write) in the same session
    let body = invoke_body(&fx, "fs://workspace/repo/src/lib.rs", "fs/read", json!({"path": "src/lib.rs"}), "sess-deny");
    let (status, _) = post(&client, bed.proxy_addr, "/invoke", body).await;
    assert_eq!(status, 200);
    let body = invoke_body(&fx, "fs://workspace/repo/src/lib.rs", "fs/write", json!({"path": "src/lib.rs"}), "sess-deny");
    let (status, _) = post(&client, bed.proxy_addr, "/invoke", body).await;
    assert_eq!(status, 403);

    tokio::time::sleep(std::time::Duration::from_millis(150)).await;
    let car_bytes = std::fs::read(bed.spool_dir.join("sess-deny.car")).unwrap();
    let parsed = wardline_spool::car::read_car(&car_bytes).unwrap();
    assert_eq!(parsed.blocks.len(), 2, "both the allow and the deny are archived");
    let allow: wardline_spool::ToolReceipt = serde_json::from_slice(&parsed.blocks[0].block).unwrap();
    let deny: wardline_spool::ToolReceipt = serde_json::from_slice(&parsed.blocks[1].block).unwrap();
    assert_eq!(allow.decision, "allow");
    assert_eq!(deny.decision, "deny");
    assert!(deny.reason.starts_with("403"), "reason: {}", deny.reason);
    assert_eq!(deny.capability["can"], "fs/write");
    assert_eq!(deny.prev_cid, allow.cid_string());
    assert_eq!(deny.signer_did, operator_did);
    deny.verify_signature().unwrap();
    let _ = std::fs::remove_dir_all(&bed.spool_dir);
}

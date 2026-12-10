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

    let state = Arc::new(AppState::new(
        vec![root_did.to_string()],
        operator_key,
        Some(spool_addr.to_string()),
    ));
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

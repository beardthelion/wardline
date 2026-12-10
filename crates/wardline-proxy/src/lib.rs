//! wardline-proxy: synchronous HTTP/MCP boundary enforcement and SSRF egress proxy.

pub mod receipt;
pub mod ssrf;

use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::extract::State;
use axum::http::StatusCode;
use axum::response::IntoResponse;
use axum::routing::{get, post};
use axum::{Json, Router};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

use wardline_core::chain::{collect_ancestry, verify_chain, verify_pop_signature};
use wardline_core::revocation::{
    verify_revocation_authorization, RevocationStore, SignedRevocation,
};
use wardline_core::{capability_granted, WardlineError};
use wardline_core::UcanToken;

use receipt::{ReceiptEmitter, SessionTracker, ToolReceipt};
use ssrf::{pinned_client, resolve_public};

pub fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("system clock before epoch").as_secs()
}

pub struct AppState {
    pub store: RevocationStore,
    pub root_dids: Vec<String>,
    pub operator_key: SigningKey,
    pub emitter: Option<ReceiptEmitter>,
    pub tracker: SessionTracker,
    pub spool_connected: AtomicBool,
    pub max_resp_kb: u64,
}

impl AppState {
    pub fn new(root_dids: Vec<String>, operator_key: SigningKey, spool_addr: Option<String>) -> Self {
        Self {
            store: RevocationStore::default(),
            root_dids,
            operator_key,
            emitter: spool_addr.map(|a| ReceiptEmitter::new(&a)),
            tracker: SessionTracker::default(),
            spool_connected: AtomicBool::new(false),
            max_resp_kb: 256,
        }
    }
}

fn err_response(status: StatusCode, err: impl std::fmt::Display) -> (StatusCode, Json<Value>) {
    (status, Json(json!({ "error": err.to_string() })))
}

fn wardline_status(err: &WardlineError) -> StatusCode {
    match err {
        WardlineError::NotAuthorized(_) | WardlineError::UnauthorizedRevocation(_) => StatusCode::FORBIDDEN,
        WardlineError::InvalidSignature(_) => StatusCode::UNAUTHORIZED,
        WardlineError::InvalidTime(_) | WardlineError::Attenuation(_) | WardlineError::Encoding(_) => StatusCode::BAD_REQUEST,
        WardlineError::Revoked(_) => StatusCode::FORBIDDEN,
        WardlineError::StaleSync(_) => StatusCode::SERVICE_UNAVAILABLE,
        _ => StatusCode::BAD_REQUEST,
    }
}

#[derive(Debug, Deserialize)]
pub struct InvokeRequest {
    pub ucan_token: UcanToken,
    #[serde(default)]
    pub prf_tokens: Vec<UcanToken>,
    pub pop_signature: String,
    pub pop_timestamp: u64,
    pub worker_did: String,
    pub capability: InvokeCapability,
    #[serde(default)]
    pub params: Value,
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Debug, Deserialize, Serialize, Clone)]
pub struct InvokeCapability {
    pub with: String,
    pub can: String,
}

#[derive(Debug, Deserialize)]
pub struct RevokeRequest {
    pub revocation: SignedRevocation,
    pub target_token: UcanToken,
    #[serde(default)]
    pub prf_tokens: Vec<UcanToken>,
}

#[derive(Debug, Deserialize)]
pub struct EpochRequest {
    pub did: String,
    pub epoch: u64,
    pub ts: u64,
    pub sig: String,
}

#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub crl_last_sync_ts: u64,
    pub crl_sync_age_secs: u64,
    pub epoch_watermarks: std::collections::HashMap<String, u64>,
    pub spool_connected: bool,
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/invoke", post(invoke_handler))
        .route("/revoke", post(revoke_handler))
        .route("/epoch", post(epoch_handler))
        .route("/health", get(health_handler))
        .with_state(state)
}

async fn health_handler(State(state): State<Arc<AppState>>) -> Json<HealthResponse> {
    let now = now_secs();
    let last = state.store.last_sync_ts();
    Json(HealthResponse {
        status: "ok",
        crl_last_sync_ts: last,
        crl_sync_age_secs: now.saturating_sub(last),
        epoch_watermarks: state.store.epoch_watermarks(),
        spool_connected: state.spool_connected.load(Ordering::Relaxed),
    })
}

async fn revoke_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RevokeRequest>,
) -> Result<impl IntoResponse, (StatusCode, Json<Value>)> {
    verify_revocation_authorization(&req.revocation, &req.target_token, &req.prf_tokens)
        .map_err(|e| err_response(wardline_status(&e), e))?;
    state.store.revoke(&req.revocation.revoke_cid);
    state.store.note_sync(now_secs());
    Ok(Json(json!({ "status": "revoked", "cid": req.revocation.revoke_cid })))
}

async fn epoch_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<EpochRequest>,
) -> Result<impl IntoResponse, (StatusCode, Json<Value>)> {
    // epoch updates must be signed by a pinned root operator DID over the canonical payload
    verify_epoch_signature(&req).map_err(|e| err_response(wardline_status(&e), e))?;
    if !state.root_dids.contains(&req.did) {
        return Err(err_response(
            StatusCode::FORBIDDEN,
            format!("{} is not a pinned root operator DID", req.did),
        ));
    }
    state.store.bump_epoch(&req.did, req.epoch);
    state.store.note_sync(now_secs());
    Ok(Json(json!({ "status": "epoch_updated", "did": req.did, "epoch": req.epoch })))
}

fn epoch_message(did: &str, epoch: u64, ts: u64) -> Vec<u8> {
    format!("wardline-epoch-v1\n{did}\n{epoch}\n{ts}").into_bytes()
}

fn verify_epoch_signature(req: &EpochRequest) -> Result<(), WardlineError> {
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;
    use base64::Engine;
    use ed25519_dalek::{Signature, Verifier};
    use wardline_core::chain::did_key_to_verifying_key;

    let key = did_key_to_verifying_key(&req.did)?;
    let raw = URL_SAFE_NO_PAD
        .decode(&req.sig)
        .map_err(|e| WardlineError::InvalidSignature(format!("bad base64url: {e}")))?;
    let arr: [u8; 64] = raw
        .try_into()
        .map_err(|_| WardlineError::InvalidSignature("signature must be 64 bytes".into()))?;
    let sig = Signature::from_bytes(&arr);
    key.verify(&epoch_message(&req.did, req.epoch, req.ts), &sig)
        .map_err(|_| WardlineError::InvalidSignature("epoch update".into()))
}

fn sha256_hex(data: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

fn random_session_id() -> String {
    use rand::Rng;
    let mut bytes = [0u8; 16];
    rand::thread_rng().fill(&mut bytes);
    hex::encode(bytes)
}

/// Parse a `net://<proto>/<host>/<path-prefix>` capability URI into (proto, host, path_prefix).
fn parse_net_uri(with: &str) -> Option<(String, String, String)> {
    let rest = with.strip_prefix("net://")?;
    let mut it = rest.splitn(3, '/');
    let proto = it.next()?.to_string();
    let host = it.next()?.to_string();
    let path = it.next().unwrap_or("").to_string();
    Some((proto, host, path))
}

pub struct InvokeOutcome {
    pub output: Value,
    pub receipt_cid: String,
    pub session_id: String,
    pub seq: u64,
}

/// The enforcement pipeline, factored out of the HTTP handler for integration testing.
pub async fn enforce_invoke(state: &Arc<AppState>, req: &InvokeRequest) -> Result<InvokeOutcome, (StatusCode, Json<Value>)> {
    let now = now_secs();
    let fail = |e: WardlineError| err_response(wardline_status(&e), e);

    // 0. reject traversal outright before anything else
    if req.capability.with.split('/').any(|s| s == "..") {
        return Err(err_response(StatusCode::BAD_REQUEST, "path traversal in capability URI"));
    }

    // 1. worker proof-of-possession over (method, resource, body hash, timestamp)
    let params_bytes = serde_json::to_vec(&req.params).expect("params serialization is infallible");
    let body_sha256 = sha256_hex(&params_bytes);
    verify_pop_signature(
        &req.worker_did,
        "POST",
        &req.capability.with,
        &body_sha256,
        req.pop_timestamp,
        &req.pop_signature,
        now,
        30,
    )
    .map_err(fail)?;

    // the pop signer must be the leaf token audience — the delegatee exercising the capability
    if req.ucan_token.aud != req.worker_did {
        return Err(err_response(
            StatusCode::FORBIDDEN,
            format!("worker {} is not the leaf token audience {}", req.worker_did, req.ucan_token.aud),
        ));
    }

    // 2. full chain verification: signatures, time validity, monotonic attenuation, pinned root
    verify_chain(&req.ucan_token, &req.prf_tokens, &state.root_dids, now).map_err(fail)?;

    // revocation / epoch / sync watchdog over the token plus its issuer ancestry
    let ancestry = collect_ancestry(&req.ucan_token, &req.prf_tokens).map_err(fail)?;
    let issuers: Vec<String> = ancestry.into_iter().collect();
    state.store.check_token(&req.ucan_token, &issuers, now).map_err(fail)?;

    // the leaf token must actually grant the requested capability
    capability_granted(&req.ucan_token, &req.capability.with, &req.capability.can).map_err(fail)?;

    // 3. execute within the boundary (net:// capabilities go through the SSRF egress guard)
    let output = execute_capability(state, req).await?;

    // 4. emit the signed tool receipt to the spooler
    let session_id = req.session_id.clone().unwrap_or_else(random_session_id);
    let (seq, prev_cid) = state.tracker.next(&session_id);
    let output_bytes = serde_json::to_vec(&output).expect("output serialization is infallible");
    let mut receipt = ToolReceipt {
        session_id: session_id.clone(),
        seq,
        prev_cid,
        actor_did: req.worker_did.clone(),
        auth_ucan_cid: req.ucan_token.cid(),
        capability: json!({ "with": req.capability.with, "can": req.capability.can }),
        input_sha256: body_sha256,
        output_sha256: sha256_hex(&output_bytes),
        ts: now,
        sig: String::new(),
    };
    receipt.sign(&state.operator_key);
    let cid = receipt.cid();
    state.tracker.advance(&session_id, &cid);

    if let Some(emitter) = &state.emitter {
        match emitter.emit(&receipt).await {
            Ok(()) => {
                state.spool_connected.store(true, Ordering::Relaxed);
            }
            Err(e) => {
                state.spool_connected.store(false, Ordering::Relaxed);
                tracing_warn(&format!("spool emission failed: {e}"));
            }
        }
    }

    Ok(InvokeOutcome { output, receipt_cid: cid, session_id, seq })
}

fn tracing_warn(msg: &str) {
    eprintln!("wardline-proxy warn: {msg}");
}

async fn execute_capability(state: &Arc<AppState>, req: &InvokeRequest) -> Result<Value, (StatusCode, Json<Value>)> {
    if let Some((proto, host, _path_prefix)) = parse_net_uri(&req.capability.with) {
        if req.capability.can != "net/get" && req.capability.can != "net/post" {
            return Err(err_response(
                StatusCode::BAD_REQUEST,
                format!("unsupported network ability '{}'", req.capability.can),
            ));
        }
        return execute_net(state, req, &proto, &host).await;
    }
    // fs/git execution is performed by the calling worker inside its own sandbox; the proxy
    // records the authorization decision as the enforcement evidence.
    Ok(json!({
        "status": "authorized",
        "with": req.capability.with,
        "can": req.capability.can,
    }))
}

async fn execute_net(
    state: &Arc<AppState>,
    req: &InvokeRequest,
    proto: &str,
    host: &str,
) -> Result<Value, (StatusCode, Json<Value>)> {
    let path = req
        .params
        .get("path")
        .and_then(Value::as_str)
        .unwrap_or("")
        .trim_start_matches('/');
    let port: u16 = req
        .params
        .get("port")
        .and_then(Value::as_u64)
        .unwrap_or(if proto == "https" { 443 } else { 80 })
        .try_into()
        .map_err(|_| err_response(StatusCode::BAD_REQUEST, "invalid port"))?;
    let url = format!("{proto}://{host}:{port}/{path}");
    let parsed = url::Url::parse(&url).map_err(|e| err_response(StatusCode::BAD_REQUEST, format!("bad url: {e}")))?;
    let url_host = parsed.host_str().ok_or_else(|| err_response(StatusCode::BAD_REQUEST, "url has no host"))?;
    if url_host != host {
        return Err(err_response(StatusCode::BAD_REQUEST, "url host mismatch"));
    }

    // SSRF guard: resolve, classify, reject non-public, pin the socket, disable redirects
    let addr = resolve_public(host, port)
        .await
        .map_err(|e| err_response(StatusCode::FORBIDDEN, e))?;
    let client = pinned_client(host, addr).map_err(|e| err_response(StatusCode::INTERNAL_SERVER_ERROR, e))?;

    let resp = client
        .get(&url)
        .send()
        .await
        .map_err(|e| err_response(StatusCode::BAD_GATEWAY, format!("egress failed: {e}")))?;
    let status = resp.status().as_u16();
    let cap_bytes = state.max_resp_kb * 1024;
    let body = resp
        .bytes()
        .await
        .map_err(|e| err_response(StatusCode::BAD_GATEWAY, format!("egress body read failed: {e}")))?;
    let truncated = body.len() as u64 > cap_bytes;
    let body = &body[..body.len().min(cap_bytes as usize)];
    Ok(json!({
        "status": status,
        "body_sha256": sha256_hex(body),
        "body_len": body.len(),
        "truncated": truncated,
        "pinned_addr": addr.to_string(),
    }))
}

async fn invoke_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<InvokeRequest>,
) -> Result<impl IntoResponse, (StatusCode, Json<Value>)> {
    let outcome = enforce_invoke(&state, &req).await?;
    Ok(Json(json!({
        "status": "ok",
        "output": outcome.output,
        "receipt_cid": outcome.receipt_cid,
        "session_id": outcome.session_id,
        "seq": outcome.seq,
    })))
}

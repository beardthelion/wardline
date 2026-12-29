//! wardline-proxy: synchronous HTTP/MCP boundary enforcement and SSRF egress proxy.

pub mod caveats;
pub mod crl;
pub mod receipt;
pub mod ssrf;
pub mod upstream;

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
    verify_epoch_update, verify_revocation_authorization, RevocationStore, SignedEpochUpdate,
    SignedRevocation,
};
use wardline_core::{capability_granted, find_granting_capability, WardlineError};
use wardline_core::UcanToken;

use receipt::{ReceiptEmitter, SessionTracker, ToolReceipt, DECISION_ALLOW, DECISION_DENY};
use upstream::{McpUpstream, StdioLimits, StdioServerConfig, StdioUpstream};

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
    /// server-id -> upstream transport for MCP JSON-RPC forwarding (operator-pinned configuration)
    pub mcp_servers: std::collections::HashMap<String, McpUpstream>,
    /// allow private/loopback MCP upstreams (dev/test; keep false in production)
    pub mcp_allow_private: bool,
    /// test-only escape hatch: allow net:// egress to private/loopback targets.
    /// never exposed through configuration; production egress always requires public IPs.
    pub net_allow_private: bool,
    /// reject MCP tool calls whose arguments reference non-public addresses (on by default)
    pub mcp_arg_guard: bool,
    /// per-server overrides of the tool-argument guard (absent = use `mcp_arg_guard`, no exceptions)
    pub mcp_arg_policy: std::collections::HashMap<String, ArgGuardPolicy>,
    /// where revocations / epoch watermarks are persisted (None = memory only)
    pub crl_persist_path: Option<std::path::PathBuf>,
    /// human-readable CRL source reported by /health ("local" or the control plane URL)
    pub crl_source: String,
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
            mcp_servers: std::collections::HashMap::new(),
            mcp_allow_private: false,
            net_allow_private: false,
            mcp_arg_guard: true,
            mcp_arg_policy: std::collections::HashMap::new(),
            crl_persist_path: None,
            crl_source: "local".to_string(),
        }
    }

    /// Register HTTP JSON-RPC upstreams by URL.
    pub fn with_mcp_servers(mut self, servers: std::collections::HashMap<String, String>, allow_private: bool) -> Self {
        for (id, url) in servers {
            self.mcp_servers.insert(id, McpUpstream::Http(url));
        }
        self.mcp_allow_private = allow_private;
        self
    }

    /// Register a stdio upstream the proxy spawns and owns.
    pub fn with_stdio_server(self, id: &str, config: StdioServerConfig) -> Self {
        self.with_stdio_server_limits(id, config, StdioLimits::default())
    }

    /// Register a stdio upstream with a per-server timeout and process pool size.
    pub fn with_stdio_server_limits(mut self, id: &str, config: StdioServerConfig, limits: StdioLimits) -> Self {
        self.mcp_servers
            .insert(id.to_string(), McpUpstream::Stdio(Box::new(StdioUpstream::with_limits(config, limits))));
        self
    }

    /// Override the tool-argument guard for one server.
    pub fn with_arg_policy(mut self, id: &str, policy: ArgGuardPolicy) -> Self {
        self.mcp_arg_policy.insert(id.to_string(), policy);
        self
    }

    /// The tool-argument guard in force for `server`: (enabled, exceptions).
    pub fn arg_guard_for(&self, server: &str) -> (bool, &[ssrf::ArgHost]) {
        match self.mcp_arg_policy.get(server) {
            Some(p) => (p.enabled, &p.allow_hosts),
            None => (self.mcp_arg_guard, &[]),
        }
    }
}

/// Per-server tool-argument guard settings.
#[derive(Debug, Clone, Default)]
pub struct ArgGuardPolicy {
    pub enabled: bool,
    /// hosts this server's tools may reference even though they are non-public
    pub allow_hosts: Vec<ssrf::ArgHost>,
}

/// Per-server view reported by `/health`.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq)]
pub struct ServerHealth {
    pub transport: String,
    pub arg_guard: bool,
    #[serde(default)]
    pub allow_arg_hosts: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrency: Option<usize>,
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
    /// The revoked token plus its proof bundle enables full ancestry verification. When absent,
    /// only revocations signed by a pinned root operator are accepted (roots are axiomatic
    /// ancestors of every valid chain in the system).
    #[serde(default)]
    pub target_token: Option<UcanToken>,
    #[serde(default)]
    pub prf_tokens: Vec<UcanToken>,
}

#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
    pub crl_last_sync_ts: u64,
    pub crl_sync_age_secs: u64,
    pub epoch_watermarks: std::collections::HashMap<String, u64>,
    pub spool_connected: bool,
    pub version: &'static str,
    /// true when net:// egress rejects private/loopback/link-local/CGNAT targets
    pub egress_block_private: bool,
    /// true when MCP tool arguments are scanned for non-public URLs
    pub mcp_arg_guard: bool,
    pub mcp_servers: Vec<String>,
    /// per-server transport, guard and limits
    #[serde(default)]
    pub mcp_server_details: std::collections::BTreeMap<String, ServerHealth>,
    pub crl_source: String,
    pub crl_stale_after_secs: u64,
}

pub fn router(state: Arc<AppState>) -> Router {
    Router::new()
        .route("/invoke", post(invoke_handler))
        .route("/mcp", post(mcp_handler))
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
        version: env!("CARGO_PKG_VERSION"),
        egress_block_private: !state.net_allow_private,
        mcp_arg_guard: state.mcp_arg_guard,
        mcp_servers: {
            let mut ids: Vec<String> = state.mcp_servers.keys().cloned().collect();
            ids.sort();
            ids
        },
        mcp_server_details: state
            .mcp_servers
            .iter()
            .map(|(id, up)| {
                let (arg_guard, allow) = state.arg_guard_for(id);
                let (timeout_secs, max_concurrency) = match up {
                    McpUpstream::Stdio(s) => (Some(s.timeout.as_secs()), Some(s.max_concurrency())),
                    McpUpstream::Http(_) => (None, None),
                };
                let health = ServerHealth {
                    transport: match up {
                        McpUpstream::Stdio(_) => "stdio".into(),
                        McpUpstream::Http(_) => "http".into(),
                    },
                    arg_guard,
                    allow_arg_hosts: allow.iter().map(|h| h.to_string()).collect(),
                    timeout_secs,
                    max_concurrency,
                };
                (id.clone(), health)
            })
            .collect(),
        crl_source: state.crl_source.clone(),
        crl_stale_after_secs: 120,
    })
}

async fn revoke_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<RevokeRequest>,
) -> Result<impl IntoResponse, (StatusCode, Json<Value>)> {
    match &req.target_token {
        Some(target) => verify_revocation_authorization(&req.revocation, target, &req.prf_tokens)
            .map_err(|e| err_response(wardline_status(&e), e))?,
        None => {
            wardline_core::revocation::verify_revocation_signature(&req.revocation)
                .map_err(|e| err_response(wardline_status(&e), e))?;
            if !state.root_dids.contains(&req.revocation.iss) {
                return Err(err_response(
                    StatusCode::FORBIDDEN,
                    "revocation without a proof bundle must be signed by a pinned root operator",
                ));
            }
        }
    }
    state.store.revoke(&req.revocation.revoke_cid);
    state.store.note_sync(now_secs());
    crl::persist(&state);
    Ok(Json(json!({ "status": "revoked", "cid": req.revocation.revoke_cid })))
}

async fn epoch_handler(
    State(state): State<Arc<AppState>>,
    Json(update): Json<SignedEpochUpdate>,
) -> Result<impl IntoResponse, (StatusCode, Json<Value>)> {
    // 401 for invalid signatures / stale timestamps, 403 for unauthorized issuers / downgrades
    verify_epoch_update(&update, &state.root_dids, now_secs(), 60).map_err(|e| {
        let status = match &e {
            WardlineError::InvalidSignature(_) | WardlineError::InvalidTime(_) => StatusCode::UNAUTHORIZED,
            _ => StatusCode::FORBIDDEN,
        };
        err_response(status, e)
    })?;
    state
        .store
        .bump_epoch(&update.target_did, update.min_epoch)
        .map_err(|e| err_response(StatusCode::FORBIDDEN, e))?;
    state.store.note_sync(now_secs());
    crl::persist(&state);
    Ok(Json(json!({
        "status": "epoch_updated",
        "did": update.target_did,
        "epoch": update.min_epoch,
    })))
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

pub struct InvokeOutcome {
    pub output: Value,
    pub receipt_cid: String,
    pub session_id: String,
    pub seq: u64,
}

/// The enforcement pipeline, factored out of the HTTP handler for integration testing.
/// Shared auth verification for `/invoke` and `/mcp`: PoP, audience binding, chain, revocation,
/// capability grant, and runtime caveats. Returns the runtime limits of the granting capability.
#[allow(clippy::too_many_arguments)]
fn verify_delegation(
    state: &Arc<AppState>,
    ucan_token: &UcanToken,
    prf_tokens: &[UcanToken],
    worker_did: &str,
    pop_signature: &str,
    pop_timestamp: u64,
    resource: &str,
    can: &str,
    body_sha256: &str,
    caveat_params: &Value,
    now: u64,
) -> Result<caveats::RuntimeLimits, (StatusCode, Json<Value>)> {
    let fail = |e: WardlineError| err_response(wardline_status(&e), e);

    if resource.split('/').any(|s| s == "..") {
        return Err(err_response(StatusCode::BAD_REQUEST, "path traversal in capability URI"));
    }

    // 1. worker proof-of-possession over (method, resource, body hash, timestamp)
    verify_pop_signature(worker_did, "POST", resource, body_sha256, pop_timestamp, pop_signature, now, 30)
        .map_err(fail)?;

    // the pop signer must be the leaf token audience — the delegatee exercising the capability
    if ucan_token.aud != worker_did {
        return Err(err_response(
            StatusCode::FORBIDDEN,
            format!("worker {worker_did} is not the leaf token audience {}", ucan_token.aud),
        ));
    }

    // 2. full chain verification: signatures, time validity, monotonic attenuation, pinned root
    verify_chain(ucan_token, prf_tokens, &state.root_dids, now).map_err(fail)?;

    // revocation / epoch / sync watchdog over the token plus its issuer ancestry
    let ancestry = collect_ancestry(ucan_token, prf_tokens).map_err(fail)?;
    let issuers: Vec<String> = ancestry.into_iter().collect();
    state.store.check_chain(ucan_token, prf_tokens, &issuers, now).map_err(fail)?;

    // the leaf token must actually grant the requested capability
    capability_granted(ucan_token, resource, can).map_err(fail)?;

    // 3. runtime caveat enforcement against the concrete params before any execution
    let granting = find_granting_capability(ucan_token, resource, can)
        .ok_or_else(|| err_response(StatusCode::FORBIDDEN, "capability not granted"))?;
    let limits = caveats::enforce_runtime_caveats(granting, can, caveat_params)
        .map_err(|e| err_response(StatusCode::FORBIDDEN, e))?;
    Ok(limits)
}

/// What a receipt records about one gateway decision.
pub struct ReceiptInput<'a> {
    pub session_id: Option<&'a str>,
    pub worker_did: &'a str,
    pub auth_ucan_cid: &'a str,
    pub with: &'a str,
    pub can: &'a str,
    pub input_sha256: &'a str,
    pub output_bytes: &'a [u8],
    pub decision: &'a str,
    pub reason: &'a str,
}

/// Sign a hash-linked receipt and emit it to the spooler. Returns (receipt cid, session id, seq).
async fn emit_receipt(state: &Arc<AppState>, input: ReceiptInput<'_>, now: u64) -> (String, String, u64) {
    let session_id = input.session_id.map(str::to_string).unwrap_or_else(random_session_id);
    let mut receipt = ToolReceipt {
        session_id: session_id.clone(),
        actor_did: input.worker_did.to_string(),
        auth_ucan_cid: input.auth_ucan_cid.to_string(),
        capability: json!({ "with": input.with, "can": input.can }),
        input_sha256: input.input_sha256.to_string(),
        output_sha256: sha256_hex(input.output_bytes),
        ts: now,
        decision: input.decision.to_string(),
        reason: input.reason.to_string(),
        signer_did: wardline_core::verifying_key_to_did(&state.operator_key.verifying_key()),
        ..Default::default()
    };
    // allocate seq/prev and advance the chain atomically
    let (seq, cid) = state.tracker.link(&session_id, |seq, prev| {
        receipt.seq = seq;
        receipt.prev_cid = prev.to_string();
        receipt.sign(&state.operator_key);
        receipt.cid()
    });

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
    (cid, session_id, seq)
}

/// Record a denial: the signed receipt carries the claimed actor, requested capability, request
/// hash and the rejection reason, so blocked attempts are as auditable as allowed calls.
#[allow(clippy::too_many_arguments)]
async fn emit_denial(
    state: &Arc<AppState>,
    session_id: Option<&str>,
    worker_did: &str,
    ucan: &UcanToken,
    with: &str,
    can: &str,
    input_sha256: &str,
    err: &(StatusCode, Json<Value>),
    now: u64,
) {
    let reason = err.1 .0.get("error").and_then(Value::as_str).unwrap_or("denied").to_string();
    let out = serde_json::to_vec(&err.1 .0).expect("error serialization is infallible");
    emit_receipt(
        state,
        ReceiptInput {
            session_id,
            worker_did,
            auth_ucan_cid: &ucan.cid(),
            with,
            can,
            input_sha256,
            output_bytes: &out,
            decision: DECISION_DENY,
            reason: &format!("{}: {reason}", err.0.as_u16()),
        },
        now,
    )
    .await;
}

pub async fn enforce_invoke(state: &Arc<AppState>, req: &InvokeRequest) -> Result<InvokeOutcome, (StatusCode, Json<Value>)> {
    let now = now_secs();

    let params_bytes = serde_json::to_vec(&req.params).expect("params serialization is infallible");
    let body_sha256 = sha256_hex(&params_bytes);

    let result = async {
        let limits = verify_delegation(
            state,
            &req.ucan_token,
            &req.prf_tokens,
            &req.worker_did,
            &req.pop_signature,
            req.pop_timestamp,
            &req.capability.with,
            &req.capability.can,
            &body_sha256,
            &req.params,
            now,
        )?;
        // 4. execute within the boundary (net:// capabilities go through the SSRF egress guard)
        execute_capability(state, req, &limits).await
    }
    .await;
    let output = match result {
        Ok(v) => v,
        Err(err) => {
            emit_denial(
                state,
                req.session_id.as_deref(),
                &req.worker_did,
                &req.ucan_token,
                &req.capability.with,
                &req.capability.can,
                &body_sha256,
                &err,
                now,
            )
            .await;
            return Err(err);
        }
    };

    // 5. emit the signed tool receipt to the spooler
    let output_bytes = serde_json::to_vec(&output).expect("output serialization is infallible");
    let (cid, session_id, seq) = emit_receipt(
        state,
        ReceiptInput {
            session_id: req.session_id.as_deref(),
            worker_did: &req.worker_did,
            auth_ucan_cid: &req.ucan_token.cid(),
            with: &req.capability.with,
            can: &req.capability.can,
            input_sha256: &body_sha256,
            output_bytes: &output_bytes,
            decision: DECISION_ALLOW,
            reason: "",
        },
        now,
    )
    .await;

    Ok(InvokeOutcome { output, receipt_cid: cid, session_id, seq })
}

fn tracing_warn(msg: &str) {
    eprintln!("wardline-proxy warn: {msg}");
}

async fn execute_capability(
    state: &Arc<AppState>,
    req: &InvokeRequest,
    limits: &caveats::RuntimeLimits,
) -> Result<Value, (StatusCode, Json<Value>)> {
    if req.capability.with.starts_with("net://") {
        if req.capability.can != "net/get" && req.capability.can != "net/post" {
            return Err(err_response(
                StatusCode::BAD_REQUEST,
                format!("unsupported network ability '{}'", req.capability.can),
            ));
        }
        return execute_net(state, req, limits).await;
    }
    // fs/git execution is performed by the calling worker inside its own sandbox; the proxy
    // records the authorization decision as the enforcement evidence.
    Ok(json!({
        "status": "authorized",
        "with": req.capability.with,
        "can": req.capability.can,
    }))
}

/// Headers a caller may forward through the egress proxy. Everything else (hop-by-hop headers,
/// Host, Connection, etc.) is stripped. `x-` extension headers are allowed by prefix.
fn header_allowlisted(name: &str) -> bool {
    let n = name.to_ascii_lowercase();
    matches!(n.as_str(), "content-type" | "accept" | "authorization" | "user-agent" | "accept-encoding")
        || n.starts_with("x-")
}

async fn execute_net(
    state: &Arc<AppState>,
    req: &InvokeRequest,
    limits: &caveats::RuntimeLimits,
) -> Result<Value, (StatusCode, Json<Value>)> {
    // strict shared parser: rejects userinfo/query/fragment smuggling and traversal
    let parsed = wardline_core::ParsedNetUri::parse(&req.capability.with)
        .map_err(|e| err_response(StatusCode::BAD_REQUEST, e))?;
    let path = req
        .params
        .get("path")
        .and_then(Value::as_str)
        .unwrap_or("")
        .to_string();
    let default_port = if parsed.scheme == "https" { 443 } else { 80 };
    let method = match req.capability.can.as_str() {
        "net/get" => ssrf::PinnedMethod::Get,
        "net/post" => ssrf::PinnedMethod::Post,
        other => {
            return Err(err_response(
                StatusCode::BAD_REQUEST,
                format!("unsupported network ability '{other}'"),
            ))
        }
    };

    // forward only allowlisted headers from params.headers
    let mut headers: Vec<(String, String)> = Vec::new();
    if let Some(obj) = req.params.get("headers").and_then(Value::as_object) {
        for (name, value) in obj {
            if let Some(v) = value.as_str() {
                if header_allowlisted(name) {
                    headers.push((name.clone(), v.to_string()));
                }
            }
        }
    }

    // optional request body for POST: utf8 string or base64
    use base64::Engine;
    let body: Option<bytes::Bytes> = if let Some(s) = req.params.get("body").and_then(Value::as_str) {
        Some(bytes::Bytes::from(s.to_string()))
    } else if let Some(b64) = req.params.get("body_b64").and_then(Value::as_str) {
        let raw = base64::engine::general_purpose::STANDARD
            .decode(b64)
            .map_err(|e| err_response(StatusCode::BAD_REQUEST, format!("bad body_b64: {e}")))?;
        Some(bytes::Bytes::from(raw))
    } else {
        None
    };

    // caveat ceiling overrides the proxy-wide default
    let max_kb = limits.max_resp_kb.unwrap_or(state.max_resp_kb);
    let result = ssrf::fetch_pinned(
        &parsed,
        &path,
        default_port,
        max_kb * 1024,
        method,
        &headers,
        body,
        // egress targets are attacker-influenced: private IPs blocked unless the
        // test-only escape hatch is enabled on this state
        !state.net_allow_private,
    )
    .await
    .map_err(|e| {
        let status = match &e {
            ssrf::SsrfError::BlockedIp(_) => StatusCode::FORBIDDEN,
            ssrf::SsrfError::InvalidUrl(_) => StatusCode::BAD_GATEWAY,
            ssrf::SsrfError::Dns { .. } => StatusCode::BAD_GATEWAY,
        };
        err_response(status, e)
    })?;

    // return the bounded payload so callers can actually use proxied responses
    let mut out = json!({
        "status": result.status,
        "body_sha256": sha256_hex(&result.body),
        "body_len": result.body.len(),
        "truncated": result.truncated,
        "pinned_addr": result.pinned_addr.to_string(),
    });
    match std::str::from_utf8(&result.body) {
        Ok(text) => {
            out["body"] = json!(text);
        }
        Err(_) => {
            out["body_b64"] = json!(base64::engine::general_purpose::STANDARD.encode(&result.body));
        }
    }
    Ok(out)
}


#[derive(Debug, Deserialize)]
pub struct McpAuth {
    pub ucan_token: UcanToken,
    #[serde(default)]
    pub prf_tokens: Vec<UcanToken>,
    pub pop_signature: String,
    pub pop_timestamp: u64,
    pub worker_did: String,
    #[serde(default)]
    pub session_id: Option<String>,
}

#[derive(Debug, Deserialize)]
pub struct McpRequest {
    pub auth: McpAuth,
    /// operator-configured MCP server id
    pub server: String,
    /// the JSON-RPC request envelope (method `tools/list` or `tools/call`)
    pub rpc: Value,
}

fn jsonrpc_error(id: Value, code: i64, message: &str) -> Value {
    json!({ "jsonrpc": "2.0", "id": id, "error": { "code": code, "message": message } })
}

async fn mcp_handler(
    State(state): State<Arc<AppState>>,
    Json(req): Json<McpRequest>,
) -> Result<impl IntoResponse, (StatusCode, Json<Value>)> {
    let now = now_secs();
    let rpc = &req.rpc;
    let method = rpc.get("method").and_then(Value::as_str).unwrap_or("");
    let rpc_params = rpc.get("params").cloned().unwrap_or(json!({}));

    // capability shape: mcp://<server>/<tool> — for tools/list the empty tool path covers the server
    let tool = rpc_params.get("name").and_then(Value::as_str).unwrap_or("");
    let (can, resource) = match method {
        "tools/call" => ("mcp/call", format!("mcp://{}/{}", req.server, tool)),
        "tools/list" => ("mcp/list", format!("mcp://{}/", req.server)),
        _ => ("mcp/unsupported", format!("mcp://{}/", req.server)),
    };
    // pop binds worker, resource, rpc body hash and timestamp
    let rpc_bytes = serde_json::to_vec(rpc).expect("rpc serialization is infallible");
    let body_sha256 = sha256_hex(&rpc_bytes);

    match mcp_enforce_and_forward(&state, &req, method, can, &resource, &rpc_bytes, &body_sha256, now).await {
        Ok(output) => {
            // emit a signed receipt for every proxied tools/call
            if can == "mcp/call" {
                let output_bytes = serde_json::to_vec(&output).expect("output serialization is infallible");
                emit_receipt(
                    &state,
                    ReceiptInput {
                        session_id: req.auth.session_id.as_deref(),
                        worker_did: &req.auth.worker_did,
                        auth_ucan_cid: &req.auth.ucan_token.cid(),
                        with: &resource,
                        can,
                        input_sha256: &body_sha256,
                        output_bytes: &output_bytes,
                        decision: DECISION_ALLOW,
                        reason: "",
                    },
                    now,
                )
                .await;
            }
            Ok(Json(output))
        }
        Err(err) => {
            emit_denial(
                &state,
                req.auth.session_id.as_deref(),
                &req.auth.worker_did,
                &req.auth.ucan_token,
                &resource,
                can,
                &body_sha256,
                &err,
                now,
            )
            .await;
            Err(err)
        }
    }
}

#[allow(clippy::too_many_arguments)]
async fn mcp_enforce_and_forward(
    state: &Arc<AppState>,
    req: &McpRequest,
    method: &str,
    can: &str,
    resource: &str,
    rpc_bytes: &[u8],
    body_sha256: &str,
    now: u64,
) -> Result<Value, (StatusCode, Json<Value>)> {
    let rpc = &req.rpc;
    let rpc_params = rpc.get("params").cloned().unwrap_or(json!({}));

    if method != "tools/list" && method != "tools/call" {
        return Err(err_response(
            StatusCode::BAD_REQUEST,
            format!("unsupported mcp method '{method}'"),
        ));
    }
    if method == "tools/call" && rpc_params.get("name").and_then(Value::as_str).is_none() {
        return Err(err_response(StatusCode::BAD_REQUEST, "tools/call missing params.name"));
    }
    // validate the constructed capability uri with the strict parser (rejects traversal etc.)
    wardline_core::ParsedMcpUri::parse(resource)
        .map_err(|e| err_response(StatusCode::BAD_REQUEST, e))?;

    // the upstream must be operator-configured before any auth work is forwarded
    let upstream = state.mcp_servers.get(&req.server).ok_or_else(|| {
        err_response(StatusCode::BAD_REQUEST, format!("unknown mcp server '{}'", req.server))
    })?;

    let limits = verify_delegation(
        state,
        &req.auth.ucan_token,
        &req.auth.prf_tokens,
        &req.auth.worker_did,
        &req.auth.pop_signature,
        req.auth.pop_timestamp,
        resource,
        can,
        body_sha256,
        &rpc_params,
        now,
    )?;

    // defense-in-depth: block tool calls that point the upstream at internal addresses
    let (arg_guard, arg_allow) = state.arg_guard_for(&req.server);
    if can == "mcp/call" && arg_guard {
        let args = rpc_params.get("arguments").cloned().unwrap_or(Value::Null);
        ssrf::scan_tool_args_with(&args, arg_allow).await.map_err(|e| {
            err_response(StatusCode::FORBIDDEN, format!("egress guard: tool arguments rejected: {e}"))
        })?;
    }

    let max_kb = limits.max_resp_kb.unwrap_or(state.max_resp_kb);
    let mut output =
        forward_upstream(state, upstream, req, rpc, rpc_bytes, max_kb).await?;
    if can == "mcp/list" {
        filter_tool_list(&mut output, &req.auth.ucan_token, &req.server);
    }
    Ok(output)
}

/// Least privilege for discovery: only advertise tools the leaf token can actually call, so the
/// model is never offered a tool the gateway will refuse.
fn filter_tool_list(output: &mut Value, token: &UcanToken, server: &str) {
    let Some(tools) = output.pointer_mut("/result/tools").and_then(Value::as_array_mut) else { return };
    tools.retain(|tool| {
        let Some(name) = tool.get("name").and_then(Value::as_str) else { return false };
        let resource = format!("mcp://{server}/{name}");
        if wardline_core::ParsedMcpUri::parse(&resource).is_err() {
            return false;
        }
        match find_granting_capability(token, &resource, "mcp/call") {
            Some(cap) => caveats::enforce_runtime_caveats(cap, "mcp/call", &json!({ "name": name })).is_ok(),
            None => false,
        }
    });
}

/// Re-run the revocation, epoch and sync-watchdog checks for the whole chain. Called right
/// before forwarding, after any wait for a stdio pool slot, so a revocation or epoch bump that
/// commits while a call is queued still stops that call.
fn recheck_revocation(
    state: &Arc<AppState>,
    req: &McpRequest,
) -> Result<(), (StatusCode, Json<Value>)> {
    let fail = |e: WardlineError| err_response(wardline_status(&e), e);
    let ancestry = collect_ancestry(&req.auth.ucan_token, &req.auth.prf_tokens).map_err(fail)?;
    let issuers: Vec<String> = ancestry.into_iter().collect();
    state
        .store
        .check_chain(&req.auth.ucan_token, &req.auth.prf_tokens, &issuers, now_secs())
        .map_err(fail)
}

async fn forward_upstream(
    state: &Arc<AppState>,
    upstream: &McpUpstream,
    req: &McpRequest,
    rpc: &Value,
    rpc_bytes: &[u8],
    max_kb: u64,
) -> Result<Value, (StatusCode, Json<Value>)> {
    let server = req.server.as_str();
    let id = rpc.get("id").cloned().unwrap_or(Value::Null);
    match upstream {
        McpUpstream::Stdio(stdio) => {
            let permit = stdio.acquire().await.map_err(|e| {
                err_response(StatusCode::BAD_GATEWAY, format!("upstream '{server}' failed: {e}"))
            })?;
            recheck_revocation(state, req)?;
            stdio.call_with_permit(permit, rpc, max_kb * 1024).await.map_err(|e| {
                err_response(StatusCode::BAD_GATEWAY, format!("upstream '{server}' failed: {e}"))
            })
        }
        McpUpstream::Http(url) => {
            recheck_revocation(state, req)?;
            // forward through the pinning client (no redirects, streaming ceiling)
            let upstream_headers = vec![
                ("content-type".to_string(), "application/json".to_string()),
                ("accept".to_string(), "application/json".to_string()),
            ];
            let result = ssrf::fetch_url_pinned(
                url,
                max_kb * 1024,
                &upstream_headers,
                bytes::Bytes::from(rpc_bytes.to_vec()),
                !state.mcp_allow_private,
            )
            .await
            .map_err(|e| {
                let status = match &e {
                    ssrf::SsrfError::BlockedIp(_) => StatusCode::FORBIDDEN,
                    _ => StatusCode::BAD_GATEWAY,
                };
                err_response(status, e)
            })?;
            Ok(serde_json::from_slice(&result.body).unwrap_or_else(|_| {
                jsonrpc_error(id.clone(), -32000, "upstream returned non-json or truncated payload")
            }))
        }
    }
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

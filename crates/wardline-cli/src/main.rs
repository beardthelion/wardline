//! wardline CLI: zero-friction MCP security gateway (init, up, doctor, audit) plus capability
//! tooling (keygen, mint, revoke, bump-epoch, mcp-call, mcp-stdio, verify-car).

mod audit;
mod config;
mod demo_server;
mod doctor;
mod init;
mod ojson;
mod uninit;
mod up;

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use serde_json::{json, Value};

use wardline_core::attenuation::{Capability, UcanToken};
use wardline_core::chain::{sign_pop_message, sign_token};
use wardline_core::keys::{
    did_for_signing_key, generate_signing_key, signing_key_from_seed_hex, signing_key_to_seed_hex,
};
use wardline_core::revocation::{SignedEpochUpdate, SignedRevocation};
use wardline_spool::ans104::DataItem;
use wardline_spool::car::read_car;
use wardline_spool::ToolReceipt;

use ed25519_dalek::SigningKey;

#[derive(Parser)]
#[command(name = "wardline", version, about = "MCP security gateway: SSRF protection, UCAN capability scoping and tamper-evident audit logs")]
struct Cli {
    /// Machine-readable JSON on stdout for every subcommand (errors: {"ok":false,"error":...})
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    command: Command,
}

/// Successful command output: `json` is printed in --json mode, `human` otherwise. A null
/// `json` means `human` is already machine-readable (e.g. an audit report) and is printed as-is.
pub struct CmdOutput {
    pub json: Value,
    pub human: String,
}

/// Command failure. In --json mode `details` (or `human`, when it is already machine-readable)
/// is printed to stdout; otherwise `{"ok":false,"error":msg}`.
pub struct CmdError {
    pub msg: String,
    pub details: Option<Value>,
    pub human: Option<String>,
}

impl From<String> for CmdError {
    fn from(msg: String) -> Self {
        Self { msg, details: None, human: None }
    }
}

type CmdResult = Result<CmdOutput, CmdError>;

#[derive(clap::Args)]
struct MintArgs {
    /// Hex-encoded 32-byte issuer seed, or a path to a keygen JSON/hex file
    #[arg(long)]
    iss_key: String,
    /// Audience DID (did:key:z6Mk...)
    #[arg(long)]
    aud: String,
    /// Capability resource URI
    #[arg(long)]
    with: String,
    /// Capability ability
    #[arg(long)]
    can: String,
    /// Caveats JSON object
    #[arg(long, default_value = "{}")]
    nb: String,
    /// Time-to-live in seconds
    #[arg(long, default_value_t = 3600)]
    ttl: u64,
    /// Embed epoch nonce: nnc = "epoch:<N>:<uuid>"
    #[arg(long)]
    epoch: Option<u64>,
    /// Proof chain CID (repeatable)
    #[arg(long)]
    prf: Vec<String>,
}

#[derive(Subcommand)]
enum Command {
    /// Detect MCP client configs, create identity + least-privilege policy, and wrap servers
    Init(init::InitArgs),
    /// Restore wrapped MCP client entries to their original commands (keeps keys and wardline.toml)
    Uninit(uninit::UninitArgs),
    /// Run the gateway (proxy + provenance spooler) from wardline.toml
    Up(up::UpArgs),
    /// Check config, keys, delegation, gateway health, CRL watchdog and spool
    Doctor(doctor::DoctorArgs),
    /// Provenance reports
    Audit {
        #[command(subcommand)]
        command: audit::AuditCommand,
    },
    /// Built-in side-effect-free stdio MCP server (tools: echo, fetch, delete_repo) for demos
    DemoServer,
    /// Generate a new Ed25519 keypair and did:key
    Keygen {
        /// Write {"did": ..., "secret_hex": ...} JSON to this path instead of printing
        #[arg(long)]
        out: Option<PathBuf>,
    },
    /// Mint and sign a new UCAN token
    Mint(MintArgs),
    /// Sign a revocation and POST it to a proxy
    Revoke {
        /// Proxy base URL, e.g. http://127.0.0.1:8080
        #[arg(long)]
        proxy: String,
        #[arg(long)]
        iss_key: String,
        /// CID of the UCAN to revoke
        #[arg(long)]
        cid: String,
        #[arg(long)]
        reason: String,
    },
    /// Sign an epoch update and POST it to a proxy
    BumpEpoch {
        #[arg(long)]
        proxy: String,
        #[arg(long)]
        iss_key: String,
        #[arg(long)]
        target_did: String,
        #[arg(long)]
        min_epoch: u64,
    },
    /// Call an MCP method through the proxy with UCAN + PoP auth
    McpCall {
        #[command(flatten)]
        auth: McpAuthArgs,
        /// Operator-configured MCP server id
        #[arg(long)]
        server: String,
        /// MCP method: tools/list or tools/call
        #[arg(long)]
        method: String,
        /// Tool name (required for tools/call)
        #[arg(long)]
        tool: Option<String>,
        /// Tool arguments JSON object
        #[arg(long, default_value = "{}")]
        args: String,
        /// Provenance session id (random if omitted)
        #[arg(long)]
        session_id: Option<String>,
    },
    /// Newline-delimited JSON-RPC stdio bridge: signs stdin requests with PoP and forwards
    /// them to the proxy /mcp endpoint, writing responses to stdout
    McpStdio {
        #[command(flatten)]
        auth: McpAuthArgs,
        /// Operator-configured MCP server id
        #[arg(long)]
        server: String,
        /// Provenance session id (random if omitted)
        #[arg(long)]
        session_id: Option<String>,
    },
    /// Verify a CARv1 provenance file: hash links, receipt signatures, optional ANS-104 bundle
    VerifyCar {
        car_path: PathBuf,
        /// Also verify this ANS-104 data item file against the CAR
        #[arg(long)]
        ans104: Option<PathBuf>,
        /// Require receipts to be signed by this proxy DID
        #[arg(long)]
        proxy_did: Option<String>,
    },
}

/// Auth material for mcp-call / mcp-stdio: explicit flags, or everything from a wardline home.
#[derive(clap::Args, Debug)]
struct McpAuthArgs {
    /// wardline home: proxy URL, agent key and UCAN come from its wardline.toml. Used when
    /// --proxy/--worker-key/--ucan are not all given (default: $WARDLINE_HOME or ~/.wardline)
    #[arg(long)]
    home: Option<PathBuf>,
    /// Proxy base URL, e.g. http://127.0.0.1:8787
    #[arg(long)]
    proxy: Option<String>,
    /// Hex-encoded worker seed, or a path to a keygen JSON/hex file
    #[arg(long)]
    worker_key: Option<String>,
    /// UCAN token JSON, inline or as a file path
    #[arg(long)]
    ucan: Option<String>,
    /// Proof-chain UCAN token JSON, inline or file path (repeatable)
    #[arg(long)]
    prf: Vec<String>,
}

pub fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("clock before epoch").as_secs()
}

pub fn load_signing_key(hex_or_file: &str) -> Result<SigningKey, String> {
    // direct hex seed
    if hex_or_file.len() == 64 && hex_or_file.chars().all(|c| c.is_ascii_hexdigit()) {
        return signing_key_from_seed_hex(hex_or_file).map_err(|e| e.to_string());
    }
    // file: either raw hex or keygen json
    let content = std::fs::read_to_string(hex_or_file)
        .map_err(|e| format!("cannot read key file {hex_or_file}: {e}"))?;
    let trimmed = content.trim();
    if trimmed.len() == 64 && trimmed.chars().all(|c| c.is_ascii_hexdigit()) {
        return signing_key_from_seed_hex(trimmed).map_err(|e| e.to_string());
    }
    let value: serde_json::Value =
        serde_json::from_str(trimmed).map_err(|e| format!("key file is neither hex nor keygen json: {e}"))?;
    let seed = value
        .get("secret_hex")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "key json missing secret_hex".to_string())?;
    signing_key_from_seed_hex(seed).map_err(|e| e.to_string())
}

pub fn random_uuid() -> String {
    use rand::Rng;
    let mut b = [0u8; 16];
    rand::thread_rng().fill(&mut b);
    b[6] = (b[6] & 0x0f) | 0x40;
    b[8] = (b[8] & 0x3f) | 0x80;
    format!(
        "{}-{}-{}-{}-{}",
        hex::encode(&b[0..4]),
        hex::encode(&b[4..6]),
        hex::encode(&b[6..8]),
        hex::encode(&b[8..10]),
        hex::encode(&b[10..16])
    )
}

fn cmd_keygen(out: Option<PathBuf>) -> CmdResult {
    let key = generate_signing_key();
    let did = did_for_signing_key(&key);
    let secret_hex = signing_key_to_seed_hex(&key);
    match out {
        Some(path) => {
            let record = json!({ "did": did, "secret_hex": secret_hex });
            let mut bytes = serde_json::to_vec_pretty(&record).unwrap();
            bytes.push(b'\n');
            init::write_private(&path, &bytes)?;
            Ok(CmdOutput {
                json: json!({ "ok": true, "did": did, "path": path.display().to_string() }),
                human: format!("wrote {}\n", path.display()),
            })
        }
        None => Ok(CmdOutput {
            json: json!({ "ok": true, "did": did, "secret_hex": secret_hex }),
            human: format!("did: {did}\nsecret_hex: {secret_hex}\n"),
        }),
    }
}

fn cmd_mint(args: MintArgs) -> CmdResult {
    let key = load_signing_key(&args.iss_key)?;
    let nb_value: serde_json::Value =
        serde_json::from_str(&args.nb).map_err(|e| format!("--nb is not valid json: {e}"))?;
    let nb_map = nb_value
        .as_object()
        .ok_or_else(|| "--nb must be a json object".to_string())?
        .iter()
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let now = now_secs();
    let mut token = UcanToken {
        ucv: "0.10.0".into(),
        iss: did_for_signing_key(&key),
        aud: args.aud.clone(),
        nbf: now,
        exp: now + args.ttl,
        nnc: args.epoch.map(|e| format!("epoch:{e}:{}", random_uuid())),
        att: vec![Capability { with: args.with.clone(), can: args.can.clone(), nb: nb_map }],
        fct: Default::default(),
        prf: args.prf,
        sig: String::new(),
    };
    sign_token(&mut token, &key);
    let cid = token.cid();
    eprintln!("cid: {cid}");
    Ok(CmdOutput {
        json: json!({ "ok": true, "cid": cid, "token": token }),
        human: format!("{}\n", serde_json::to_string_pretty(&token).unwrap()),
    })
}

async fn post_json(client: &reqwest::Client, url: &str, body: serde_json::Value) -> CmdResult {
    let resp = client
        .post(url)
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("POST {url} failed: {e}"))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    let parsed: Value = serde_json::from_str(&text).unwrap_or(json!({ "body": text }));
    if !status.is_success() {
        return Err(CmdError {
            msg: format!("POST {url} returned {status}: {text}"),
            details: Some(json!({ "ok": false, "status": status.as_u16(), "response": parsed })),
            human: None,
        });
    }
    Ok(CmdOutput { json: json!({ "ok": true, "status": status.as_u16(), "response": parsed }), human: format!("{text}\n") })
}

async fn cmd_revoke(proxy: &str, iss_key: &str, cid: &str, reason: &str) -> CmdResult {
    let key = load_signing_key(iss_key)?;
    let mut rev = SignedRevocation {
        iss: did_for_signing_key(&key),
        revoke_cid: cid.to_string(),
        reason: reason.to_string(),
        ts: now_secs(),
        sig: String::new(),
    };
    rev.sign(&key);
    let client = reqwest::Client::new();
    post_json(&client, &format!("{}/revoke", proxy.trim_end_matches('/')), json!({ "revocation": rev })).await
}

async fn cmd_bump_epoch(proxy: &str, iss_key: &str, target_did: &str, min_epoch: u64) -> CmdResult {
    let key = load_signing_key(iss_key)?;
    let mut update = SignedEpochUpdate {
        iss: did_for_signing_key(&key),
        target_did: target_did.to_string(),
        min_epoch,
        ts: now_secs(),
        sig: String::new(),
    };
    update.sign(&key);
    let client = reqwest::Client::new();
    post_json(&client, &format!("{}/epoch", proxy.trim_end_matches('/')), json!({
        "iss": update.iss,
        "target_did": update.target_did,
        "min_epoch": update.min_epoch,
        "ts": update.ts,
        "sig": update.sig,
    }))
    .await
}

fn cmd_verify_car(car_path: &PathBuf, ans104: Option<PathBuf>, proxy_did: Option<String>) -> CmdResult {
    let bytes = std::fs::read(car_path).map_err(|e| format!("cannot read {}: {e}", car_path.display()))?;
    let car = read_car(&bytes).map_err(|e| e.to_string())?;

    let mut prev_cid = String::new();
    let mut errors: Vec<String> = Vec::new();
    for (i, blk) in car.blocks.iter().enumerate() {
        let receipt: ToolReceipt = match serde_json::from_slice(&blk.block) {
            Ok(r) => r,
            Err(e) => {
                errors.push(format!("block {i}: not a valid receipt json: {e}"));
                continue;
            }
        };
        // content addressing: cid must match the canonical sig-stripped bytes
        if receipt.cid_bytes() != blk.cid {
            errors.push(format!("block {i}: cid does not match recomputed canonical receipt hash"));
        }
        // hash chain continuity
        if receipt.prev_cid != prev_cid {
            errors.push(format!("block {i}: prev_cid '{}' does not link to previous block '{}'", receipt.prev_cid, prev_cid));
        }
        // signature validity
        if let Err(e) = receipt.verify_signature() {
            errors.push(format!("block {i}: receipt signature invalid: {e}"));
        }
        if let Some(required) = &proxy_did {
            if receipt.signer() != required {
                errors.push(format!("block {i}: signer {} is not the required proxy did {required}", receipt.signer()));
            }
        }
        prev_cid = receipt.cid_string();
    }
    let count = car.blocks.len();

    let mut ans104_ok = Value::Null;
    if let Some(item_path) = ans104 {
        let item_bytes = std::fs::read(&item_path).map_err(|e| format!("cannot read {}: {e}", item_path.display()))?;
        let item = DataItem::parse(&item_bytes).map_err(|e| e.to_string())?;
        // deep-hash ed25519 signature against owner key
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        let owner: [u8; 32] = item.owner.clone().try_into().map_err(|_| "bad owner length".to_string())?;
        let vk = VerifyingKey::from_bytes(&owner).map_err(|e| format!("bad owner key: {e}"))?;
        let sig_bytes: [u8; 64] =
            item.signature.clone().try_into().map_err(|_| "bad signature length".to_string())?;
        let mut item_errors = Vec::new();
        if vk.verify(&item.signing_digest(), &Signature::from_bytes(&sig_bytes)).is_err() {
            item_errors.push("ANS-104 deep-hash signature invalid".to_string());
        }
        // root-cid tag matches the car header root and payload matches the car bytes
        let tags: std::collections::HashMap<_, _> = item.tags.iter().cloned().collect();
        let header_root = car.root_cids.first().map(|r| wardline_core::cidutil::cid_bytes_to_string(r)).unwrap_or_default();
        match tags.get("Root-CID") {
            None => item_errors.push("ANS-104 item missing Root-CID tag".to_string()),
            Some(root_tag) if *root_tag != header_root => {
                item_errors.push(format!("Root-CID tag {root_tag} does not match car header root {header_root}"))
            }
            _ => {}
        }
        if item.data != bytes {
            item_errors.push("ANS-104 payload does not match the car file bytes".to_string());
        }
        ans104_ok = json!(item_errors.is_empty());
        errors.extend(item_errors);
    }

    let report = json!({ "ok": errors.is_empty(), "receipts": count, "errors": errors, "ans104_verified": ans104_ok });
    if !errors.is_empty() {
        let human = errors.iter().map(|e| format!("{e}\n")).collect::<String>();
        return Err(CmdError {
            msg: format!("{} verification error(s) across {count} blocks", errors.len()),
            details: Some(report),
            human: Some(human),
        });
    }
    let mut human = String::new();
    if ans104_ok == json!(true) {
        human.push_str("ans104: deep-hash signature valid, Root-CID matches car header root\n");
    }
    human.push_str(&format!("ok: {count} receipts verified, chain links and signatures valid\n"));
    Ok(CmdOutput { json: report, human })
}

fn load_token(json_or_file: &str) -> Result<UcanToken, String> {
    let text = if json_or_file.trim_start().starts_with('{') {
        json_or_file.to_string()
    } else {
        std::fs::read_to_string(json_or_file)
            .map_err(|e| format!("cannot read ucan file {json_or_file}: {e}"))?
    };
    serde_json::from_str(&text).map_err(|e| format!("invalid ucan json: {e}"))
}

fn random_hex_id() -> String {
    use rand::Rng;
    let mut b = [0u8; 16];
    rand::thread_rng().fill(&mut b);
    hex::encode(b)
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::Digest;
    let mut h = sha2::Sha256::new();
    h.update(data);
    hex::encode(h.finalize())
}

struct McpAuthMaterial {
    proxy: String,
    worker_key: SigningKey,
    worker_did: String,
    ucan_token: UcanToken,
    /// when set, the UCAN is re-read before each request so `wardline up` refreshes apply
    ucan_path: Option<PathBuf>,
    prf_tokens: Vec<UcanToken>,
    session_id: String,
}

impl McpAuthMaterial {
    fn refresh(&mut self) -> Result<(), String> {
        if let Some(path) = &self.ucan_path {
            self.ucan_token = load_token(&path.display().to_string())?;
        }
        Ok(())
    }
}

fn load_mcp_auth(args: &McpAuthArgs, session_id: Option<String>) -> Result<McpAuthMaterial, String> {
    let session_id = session_id.unwrap_or_else(random_hex_id);
    if let (Some(proxy), Some(worker_key), Some(ucan)) = (&args.proxy, &args.worker_key, &args.ucan) {
        let key = load_signing_key(worker_key)?;
        return Ok(McpAuthMaterial {
            proxy: proxy.clone(),
            worker_did: did_for_signing_key(&key),
            worker_key: key,
            ucan_token: load_token(ucan)?,
            ucan_path: None,
            prf_tokens: args.prf.iter().map(|p| load_token(p)).collect::<Result<Vec<_>, _>>()?,
            session_id,
        });
    }
    // home mode: everything from wardline.toml (explicit flags still override)
    let home = args.home.clone().unwrap_or_else(config::default_home);
    let cfg = config::WardlineConfig::load(&home)?;
    let key_path = match &args.worker_key {
        Some(k) => k.clone(),
        None => cfg.resolve(&home, &cfg.identity.agent_key).display().to_string(),
    };
    let key = load_signing_key(&key_path)?;
    let ucan_path = match &args.ucan {
        Some(u) if u.trim_start().starts_with('{') => None,
        Some(u) => Some(PathBuf::from(u)),
        None => Some(cfg.resolve(&home, &cfg.identity.agent_ucan)),
    };
    let ucan_token = match (&ucan_path, &args.ucan) {
        (Some(p), _) => load_token(&p.display().to_string())?,
        (None, Some(inline)) => load_token(inline)?,
        (None, None) => unreachable!("ucan path is set when no inline ucan is given"),
    };
    Ok(McpAuthMaterial {
        proxy: args.proxy.clone().unwrap_or_else(|| cfg.proxy_url()),
        worker_did: did_for_signing_key(&key),
        worker_key: key,
        ucan_token,
        ucan_path,
        prf_tokens: args.prf.iter().map(|p| load_token(p)).collect::<Result<Vec<_>, _>>()?,
        session_id,
    })
}

/// Build the JSON-RPC request value and the PoP-signed auth envelope for one MCP call.
/// The PoP body hash covers the serde_json re-serialization of the rpc value, which is what
/// the proxy reconstructs from the parsed body — key ordering therefore matches exactly.
fn build_mcp_envelope(
    auth: &McpAuthMaterial,
    server: &str,
    rpc: serde_json::Value,
) -> Result<serde_json::Value, String> {
    let method = rpc.get("method").and_then(|m| m.as_str()).unwrap_or("");
    let tool = if method == "tools/call" {
        rpc.get("params")
            .and_then(|p| p.get("name"))
            .and_then(|n| n.as_str())
            .ok_or_else(|| "tools/call requires a tool name".to_string())?
        .to_string()
    } else {
        String::new()
    };
    let resource = format!("mcp://{server}/{tool}");
    // hash the canonical re-serialization, matching the proxy byte-for-byte
    let rpc_bytes = serde_json::to_vec(&rpc).map_err(|e| e.to_string())?;
    let body_hash = sha256_hex(&rpc_bytes);
    let ts = now_secs();
    let pop_signature = sign_pop_message(&auth.worker_key, "POST", &resource, &body_hash, ts);
    Ok(json!({
        "auth": {
            "ucan_token": auth.ucan_token,
            "prf_tokens": auth.prf_tokens,
            "pop_signature": pop_signature,
            "pop_timestamp": ts,
            "worker_did": auth.worker_did,
            "session_id": auth.session_id,
        },
        "server": server,
        "rpc": rpc,
    }))
}

fn build_rpc(id: serde_json::Value, method: &str, tool: Option<&str>, args: &serde_json::Value) -> Result<serde_json::Value, String> {
    match method {
        "tools/list" => Ok(json!({ "jsonrpc": "2.0", "id": id, "method": "tools/list" })),
        "tools/call" => {
            let name = tool.ok_or_else(|| "tools/call requires --tool".to_string())?;
            Ok(json!({
                "jsonrpc": "2.0",
                "id": id,
                "method": "tools/call",
                "params": { "name": name, "arguments": args },
            }))
        }
        other => Err(format!("unsupported method '{other}': use tools/list or tools/call")),
    }
}

/// POST one envelope to the proxy /mcp endpoint, returning the response body and status.
async fn post_mcp(
    client: &reqwest::Client,
    proxy: &str,
    envelope: serde_json::Value,
) -> Result<(u16, serde_json::Value), String> {
    let url = format!("{}/mcp", proxy.trim_end_matches('/'));
    let resp = client
        .post(&url)
        .json(&envelope)
        .send()
        .await
        .map_err(|e| format!("POST {url} failed: {e}"))?;
    let status = resp.status().as_u16();
    let body: serde_json::Value = resp.json().await.unwrap_or(json!({}));
    Ok((status, body))
}

async fn cmd_mcp_call(
    auth: &McpAuthArgs,
    server: &str,
    method: &str,
    tool: Option<&str>,
    args: &str,
    session_id: Option<String>,
) -> CmdResult {
    let auth = load_mcp_auth(auth, session_id)?;
    let args_value: serde_json::Value = serde_json::from_str(args).map_err(|e| format!("--args is not valid json: {e}"))?;
    let rpc = build_rpc(json!(1), method, tool, &args_value)?;
    let envelope = build_mcp_envelope(&auth, server, rpc)?;
    let client = reqwest::Client::new();
    let (status, body) = post_mcp(&client, &auth.proxy, envelope).await?;
    let human = format!("{}\n", serde_json::to_string_pretty(&body).unwrap());
    let report = json!({ "ok": (200..300).contains(&status), "status": status, "session_id": auth.session_id, "response": body });
    if !(200..300).contains(&status) {
        return Err(CmdError { msg: format!("proxy returned {status}"), details: Some(report), human: Some(human) });
    }
    Ok(CmdOutput { json: report, human })
}

fn rpc_error(id: Value, code: i64, message: impl Into<String>) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message.into()}})
}

/// Answer one client message. MCP lifecycle methods (`initialize`, `ping`) are answered locally;
/// `tools/list` and `tools/call` are signed and forwarded; notifications get no response; every
/// other method is refused (the gateway exposes tools only).
async fn bridge_message(
    auth: &mut McpAuthMaterial,
    client: &reqwest::Client,
    server: &str,
    request: &Value,
) -> Option<Value> {
    let id = request.get("id").cloned()?; // notifications carry no id and get no response
    let method = request.get("method").and_then(|m| m.as_str()).unwrap_or("").to_string();
    match method.as_str() {
        "initialize" => {
            let version = request
                .pointer("/params/protocolVersion")
                .cloned()
                .unwrap_or(json!(wardline_proxy::upstream::MCP_PROTOCOL_VERSION));
            return Some(json!({
                "jsonrpc": "2.0",
                "id": id,
                "result": {
                    "protocolVersion": version,
                    "capabilities": { "tools": { "listChanged": false } },
                    "serverInfo": { "name": format!("wardline:{server}"), "version": env!("CARGO_PKG_VERSION") },
                    "instructions": "Tool calls are capability-checked and recorded by the wardline gateway.",
                },
            }));
        }
        "ping" => return Some(json!({"jsonrpc": "2.0", "id": id, "result": {}})),
        "tools/list" | "tools/call" => {}
        other => return Some(rpc_error(id, -32601, format!("method not available through the wardline gateway: {other}"))),
    }
    let tool = request.pointer("/params/name").and_then(|n| n.as_str()).map(str::to_string);
    let args = request.pointer("/params/arguments").cloned().unwrap_or(json!({}));
    let rpc = match build_rpc(id.clone(), &method, tool.as_deref(), &args) {
        Ok(r) => r,
        Err(e) => return Some(rpc_error(id, -32602, e)),
    };
    if let Err(e) = auth.refresh() {
        return Some(rpc_error(id, -32000, e));
    }
    let envelope = match build_mcp_envelope(auth, server, rpc) {
        Ok(e) => e,
        Err(e) => return Some(rpc_error(id, -32000, e)),
    };
    Some(match post_mcp(client, &auth.proxy, envelope).await {
        Err(e) => rpc_error(id, -32000, e),
        Ok((status, mut body)) => {
            if !(200..300).contains(&status) {
                let msg = body
                    .get("error")
                    .and_then(|e| e.as_str())
                    .map(|m| format!("wardline denied ({status}): {m}"))
                    .unwrap_or_else(|| format!("proxy returned {status}"));
                rpc_error(id, -32000, msg)
            } else {
                // rebind the upstream response to the client's id
                body["id"] = id;
                body
            }
        }
    })
}

async fn cmd_mcp_stdio(auth: &McpAuthArgs, server: &str, session_id: Option<String>) -> Result<(), String> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let mut auth = load_mcp_auth(auth, session_id)?;
    let client = reqwest::Client::new();
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let mut out = tokio::io::stdout();

    while let Ok(Some(line)) = lines.next_line().await {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // malformed input is answered with a jsonrpc error carrying no id
        let response = match serde_json::from_str::<Value>(trimmed) {
            Ok(request) => bridge_message(&mut auth, &client, server, &request).await,
            Err(e) => Some(rpc_error(Value::Null, -32700, format!("parse error: {e}"))),
        };
        if let Some(value) = response {
            let mut buf = serde_json::to_vec(&value).map_err(|e| e.to_string())?;
            buf.push(b'\n');
            out.write_all(&buf).await.map_err(|e| format!("stdout write failed: {e}"))?;
            out.flush().await.map_err(|e| format!("stdout flush failed: {e}"))?;
        }
    }
    Ok(())
}

fn print_success(out: CmdOutput, json_mode: bool) {
    if json_mode && !out.json.is_null() {
        println!("{}", serde_json::to_string_pretty(&out.json).unwrap());
    } else {
        print!("{}", out.human);
    }
}

fn print_failure(err: CmdError, json_mode: bool) {
    if json_mode {
        match (err.details, err.human) {
            (Some(d), _) => println!("{}", serde_json::to_string_pretty(&d).unwrap()),
            (None, Some(h)) => print!("{h}"),
            (None, None) => println!("{}", json!({ "ok": false, "error": err.msg })),
        }
    } else {
        if let Some(h) = err.human {
            print!("{h}");
        }
        eprintln!("error: {}", err.msg);
    }
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            use clap::error::ErrorKind;
            let wants_json = std::env::args().any(|a| a == "--json");
            if wants_json && !matches!(e.kind(), ErrorKind::DisplayHelp | ErrorKind::DisplayVersion) {
                let msg = e.kind().as_str().map(str::to_string).unwrap_or_else(|| e.to_string());
                let detail = e.render().to_string();
                println!("{}", json!({ "ok": false, "error": msg, "usage": detail.trim() }));
                return ExitCode::from(2);
            }
            e.exit();
        }
    };
    let json_mode = cli.json;
    let result: CmdResult = match cli.command {
        Command::Init(args) => init::cmd_init(args),
        Command::Uninit(args) => uninit::cmd_uninit(args),
        Command::Up(args) => up::cmd_up(args, json_mode).await.map(|()| CmdOutput { json: Value::Null, human: String::new() }),
        Command::Doctor(args) => doctor::cmd_doctor(args).await,
        Command::Audit { command } => audit::cmd_audit(command),
        Command::DemoServer => demo_server::run().map(|()| CmdOutput { json: Value::Null, human: String::new() }).map_err(CmdError::from),
        Command::Keygen { out } => cmd_keygen(out),
        Command::Mint(args) => cmd_mint(args),
        Command::Revoke { proxy, iss_key, cid, reason } => cmd_revoke(&proxy, &iss_key, &cid, &reason).await,
        Command::BumpEpoch { proxy, iss_key, target_did, min_epoch } => {
            cmd_bump_epoch(&proxy, &iss_key, &target_did, min_epoch).await
        }
        Command::McpCall { auth, server, method, tool, args, session_id } => {
            cmd_mcp_call(&auth, &server, &method, tool.as_deref(), &args, session_id).await
        }
        Command::McpStdio { auth, server, session_id } => cmd_mcp_stdio(&auth, &server, session_id)
            .await
            .map(|()| CmdOutput { json: Value::Null, human: String::new() })
            .map_err(CmdError::from),
        Command::VerifyCar { car_path, ans104, proxy_did } => cmd_verify_car(&car_path, ans104, proxy_did),
    };
    match result {
        Ok(out) => {
            print_success(out, json_mode);
            ExitCode::SUCCESS
        }
        Err(e) => {
            print_failure(e, json_mode);
            ExitCode::FAILURE
        }
    }
}

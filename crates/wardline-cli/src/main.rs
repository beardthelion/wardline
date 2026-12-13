//! wardline CLI: keygen, mint, revoke, bump-epoch, verify-car.

use std::path::PathBuf;
use std::process::ExitCode;
use std::time::{SystemTime, UNIX_EPOCH};

use clap::{Parser, Subcommand};
use serde_json::json;

use wardline_core::attenuation::{Capability, UcanToken};
use wardline_core::chain::{sign_pop_message, sign_token, verify_did_signature};
use wardline_core::keys::{
    did_for_signing_key, generate_signing_key, signing_key_from_seed_hex, signing_key_to_seed_hex,
};
use wardline_core::revocation::{SignedEpochUpdate, SignedRevocation};
use wardline_spool::ans104::DataItem;
use wardline_spool::car::read_car;
use wardline_spool::ToolReceipt;

use ed25519_dalek::SigningKey;

#[derive(Parser)]
#[command(name = "wardline", version, about = "wardline capability and provenance CLI")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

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
        /// Proxy base URL, e.g. http://127.0.0.1:8080
        #[arg(long)]
        proxy: String,
        /// Hex-encoded worker seed, or a path to a keygen JSON/hex file
        #[arg(long)]
        worker_key: String,
        /// UCAN token JSON, inline or as a file path
        #[arg(long)]
        ucan: String,
        /// Proof-chain UCAN token JSON, inline or file path (repeatable)
        #[arg(long)]
        prf: Vec<String>,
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
        /// Proxy base URL, e.g. http://127.0.0.1:8080
        #[arg(long)]
        proxy: String,
        #[arg(long)]
        worker_key: String,
        /// UCAN token JSON, inline or as a file path
        #[arg(long)]
        ucan: String,
        /// Proof-chain UCAN token JSON, inline or file path (repeatable)
        #[arg(long)]
        prf: Vec<String>,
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

fn now_secs() -> u64 {
    SystemTime::now().duration_since(UNIX_EPOCH).expect("clock before epoch").as_secs()
}

fn load_signing_key(hex_or_file: &str) -> Result<SigningKey, String> {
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

fn random_uuid() -> String {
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

fn cmd_keygen(out: Option<PathBuf>) -> Result<(), String> {
    let key = generate_signing_key();
    let did = did_for_signing_key(&key);
    let secret_hex = signing_key_to_seed_hex(&key);
    match out {
        Some(path) => {
            let json = json!({ "did": did, "secret_hex": secret_hex });
            std::fs::write(&path, serde_json::to_string_pretty(&json).unwrap())
                .map_err(|e| format!("cannot write {}: {e}", path.display()))?;
            println!("wrote {}", path.display());
        }
        None => {
            println!("did: {did}");
            println!("secret_hex: {secret_hex}");
        }
    }
    Ok(())
}

fn cmd_mint(args: MintArgs) -> Result<(), String> {
    let key = load_signing_key(&args.iss_key)?;
    let aud = &args.aud;
    let with = &args.with;
    let can = &args.can;
    let ttl = args.ttl;
    let epoch = args.epoch;
    let prf = args.prf;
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
        aud: aud.to_string(),
        nbf: now,
        exp: now + ttl,
        nnc: epoch.map(|e| format!("epoch:{e}:{}", random_uuid())),
        att: vec![Capability { with: with.to_string(), can: can.to_string(), nb: nb_map }],
        fct: Default::default(),
        prf,
        sig: String::new(),
    };
    sign_token(&mut token, &key);
    eprintln!("cid: {}", token.cid());
    println!("{}", serde_json::to_string_pretty(&token).unwrap());
    Ok(())
}

async fn post_json(client: &reqwest::Client, url: &str, body: serde_json::Value) -> Result<(), String> {
    let resp = client
        .post(url)
        .json(&body)
        .send()
        .await
        .map_err(|e| format!("POST {url} failed: {e}"))?;
    let status = resp.status();
    let text = resp.text().await.unwrap_or_default();
    if !status.is_success() {
        return Err(format!("POST {url} returned {status}: {text}"));
    }
    println!("{text}");
    Ok(())
}

async fn cmd_revoke(proxy: &str, iss_key: &str, cid: &str, reason: &str) -> Result<(), String> {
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

async fn cmd_bump_epoch(proxy: &str, iss_key: &str, target_did: &str, min_epoch: u64) -> Result<(), String> {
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

fn cmd_verify_car(car_path: &PathBuf, ans104: Option<PathBuf>, proxy_did: Option<String>) -> Result<(), String> {
    let bytes = std::fs::read(car_path).map_err(|e| format!("cannot read {}: {e}", car_path.display()))?;
    let car = read_car(&bytes).map_err(|e| e.to_string())?;

    let mut prev_cid = String::new();
    let mut count = 0u64;
    let mut errors = 0u64;
    for (i, blk) in car.blocks.iter().enumerate() {
        count += 1;
        let receipt: ToolReceipt = match serde_json::from_slice(&blk.block) {
            Ok(r) => r,
            Err(e) => {
                eprintln!("block {i}: not a valid receipt json: {e}");
                errors += 1;
                continue;
            }
        };
        // content addressing: cid must match the canonical sig-stripped bytes
        let expected_cid = receipt.cid_bytes();
        if expected_cid != blk.cid {
            eprintln!("block {i}: cid does not match recomputed canonical receipt hash");
            errors += 1;
        }
        // hash chain continuity
        if receipt.prev_cid != prev_cid {
            eprintln!("block {i}: prev_cid '{}' does not link to previous block '{}'", receipt.prev_cid, prev_cid);
            errors += 1;
        }
        // signature validity
        let signer = if receipt.signer_did.is_empty() { &receipt.actor_did } else { &receipt.signer_did };
        match verify_did_signature(signer, &receipt.canonical_bytes(), &receipt.sig) {
            Ok(()) => {}
            Err(e) => {
                eprintln!("block {i}: receipt signature invalid: {e}");
                errors += 1;
            }
        }
        if let Some(required) = &proxy_did {
            if signer != required {
                eprintln!("block {i}: signer {signer} is not the required proxy did {required}");
                errors += 1;
            }
        }
        prev_cid = receipt.cid_string();
    }

    if let Some(item_path) = ans104 {
        let item_bytes = std::fs::read(&item_path).map_err(|e| format!("cannot read {}: {e}", item_path.display()))?;
        let item = DataItem::parse(&item_bytes).map_err(|e| e.to_string())?;
        // deep-hash ed25519 signature against owner key
        use ed25519_dalek::{Signature, Verifier, VerifyingKey};
        let owner: [u8; 32] = item.owner.clone().try_into().map_err(|_| "bad owner length".to_string())?;
        let vk = VerifyingKey::from_bytes(&owner).map_err(|e| format!("bad owner key: {e}"))?;
        let sig_bytes: [u8; 64] =
            item.signature.clone().try_into().map_err(|_| "bad signature length".to_string())?;
        vk.verify(&item.signing_digest(), &Signature::from_bytes(&sig_bytes))
            .map_err(|_| "ANS-104 deep-hash signature invalid".to_string())?;
        // root-cid tag matches the car header root and payload matches the car bytes
        let tags: std::collections::HashMap<_, _> = item.tags.iter().cloned().collect();
        let root_tag = tags.get("Root-CID").ok_or_else(|| "ANS-104 item missing Root-CID tag".to_string())?;
        let header_root = wardline_core::cidutil::cid_bytes_to_string(
            car.root_cids.first().ok_or_else(|| "car has no roots".to_string())?,
        );
        if *root_tag != header_root {
            return Err(format!("Root-CID tag {root_tag} does not match car header root {header_root}"));
        }
        if item.data != bytes {
            return Err("ANS-104 payload does not match the car file bytes".to_string());
        }
        println!("ans104: deep-hash signature valid, Root-CID matches car header root");
    }

    if errors > 0 {
        return Err(format!("{errors} verification error(s) across {count} blocks"));
    }
    println!("ok: {count} receipts verified, chain links and signatures valid");
    Ok(())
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
    worker_key: SigningKey,
    worker_did: String,
    ucan_token: UcanToken,
    prf_tokens: Vec<UcanToken>,
    session_id: String,
}

fn load_mcp_auth(worker_key: &str, ucan: &str, prf: &[String], session_id: Option<String>) -> Result<McpAuthMaterial, String> {
    let key = load_signing_key(worker_key)?;
    let ucan_token = load_token(ucan)?;
    let prf_tokens = prf.iter().map(|p| load_token(p)).collect::<Result<Vec<_>, _>>()?;
    Ok(McpAuthMaterial {
        worker_did: did_for_signing_key(&key),
        worker_key: key,
        ucan_token,
        prf_tokens,
        session_id: session_id.unwrap_or_else(random_hex_id),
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

#[allow(clippy::too_many_arguments)]
async fn cmd_mcp_call(
    proxy: &str,
    worker_key: &str,
    ucan: &str,
    prf: &[String],
    server: &str,
    method: &str,
    tool: Option<&str>,
    args: &str,
    session_id: Option<String>,
) -> Result<(), String> {
    let auth = load_mcp_auth(worker_key, ucan, prf, session_id)?;
    let args_value: serde_json::Value = serde_json::from_str(args).map_err(|e| format!("--args is not valid json: {e}"))?;
    let rpc = build_rpc(json!(1), method, tool, &args_value)?;
    let envelope = build_mcp_envelope(&auth, server, rpc)?;
    let client = reqwest::Client::new();
    let (status, body) = post_mcp(&client, proxy, envelope).await?;
    println!("{}", serde_json::to_string_pretty(&body).unwrap());
    if !(200..300).contains(&status) {
        return Err(format!("proxy returned {status}"));
    }
    Ok(())
}

async fn cmd_mcp_stdio(
    proxy: &str,
    worker_key: &str,
    ucan: &str,
    prf: &[String],
    server: &str,
    session_id: Option<String>,
) -> Result<(), String> {
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

    let auth = load_mcp_auth(worker_key, ucan, prf, session_id)?;
    let client = reqwest::Client::new();
    let mut lines = BufReader::new(tokio::io::stdin()).lines();
    let mut out = tokio::io::stdout();

    let write_line = async move |out: &mut tokio::io::Stdout, value: serde_json::Value| -> Result<(), String> {
        let mut buf = serde_json::to_vec(&value).map_err(|e| e.to_string())?;
        buf.push(b'\n');
        out.write_all(&buf).await.map_err(|e| format!("stdout write failed: {e}"))?;
        out.flush().await.map_err(|e| format!("stdout flush failed: {e}"))
    };

    while let Ok(Some(line)) = lines.next_line().await {
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        // malformed input is answered with a jsonrpc error carrying no id
        let request: serde_json::Value = match serde_json::from_str(trimmed) {
            Ok(v) => v,
            Err(e) => {
                let err = json!({"jsonrpc": "2.0", "id": null, "error": {"code": -32700, "message": format!("parse error: {e}")}});
                write_line(&mut out, err).await?;
                continue;
            }
        };
        let id = request.get("id").cloned().unwrap_or(serde_json::Value::Null);
        let method = request.get("method").and_then(|m| m.as_str()).unwrap_or("").to_string();
        let tool = request
            .get("params")
            .and_then(|p| p.get("name"))
            .and_then(|n| n.as_str())
            .map(str::to_string);
        let args = request
            .get("params")
            .and_then(|p| p.get("arguments"))
            .cloned()
            .unwrap_or(json!({}));

        let response = match build_rpc(id.clone(), &method, tool.as_deref(), &args) {
            Err(e) => json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32602, "message": e}}),
            Ok(rpc) => {
                match build_mcp_envelope(&auth, server, rpc) {
                    Err(e) => json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32000, "message": e}}),
                    Ok(envelope) => match post_mcp(&client, proxy, envelope).await {
                        Err(e) => json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32000, "message": e}}),
                        Ok((status, mut body)) => {
                            if !(200..300).contains(&status) {
                                let msg = body
                                    .get("error")
                                    .and_then(|e| e.as_str())
                                    .map(str::to_string)
                                    .unwrap_or_else(|| format!("proxy returned {status}"));
                                json!({"jsonrpc": "2.0", "id": id, "error": {"code": -32000, "message": msg}})
                            } else {
                                // rebind the upstream response to the client's id
                                body["id"] = id;
                                body
                            }
                        }
                    },
                }
            }
        };
        write_line(&mut out, response).await?;
    }
    Ok(())
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = Cli::parse();
    let result = match cli.command {
        Command::Keygen { out } => cmd_keygen(out),
        Command::Mint(args) => cmd_mint(args),
        Command::Revoke { proxy, iss_key, cid, reason } => cmd_revoke(&proxy, &iss_key, &cid, &reason).await,
        Command::BumpEpoch { proxy, iss_key, target_did, min_epoch } => {
            cmd_bump_epoch(&proxy, &iss_key, &target_did, min_epoch).await
        }
        Command::McpCall { proxy, worker_key, ucan, prf, server, method, tool, args, session_id } => {
            cmd_mcp_call(&proxy, &worker_key, &ucan, &prf, &server, &method, tool.as_deref(), &args, session_id).await
        }
        Command::McpStdio { proxy, worker_key, ucan, prf, server, session_id } => {
            cmd_mcp_stdio(&proxy, &worker_key, &ucan, &prf, &server, session_id).await
        }
        Command::VerifyCar { car_path, ans104, proxy_did } => cmd_verify_car(&car_path, ans104, proxy_did),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

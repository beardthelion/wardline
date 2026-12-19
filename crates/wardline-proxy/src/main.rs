//! wardline-proxy binary: synchronous capability boundary enforcement service.

use std::sync::Arc;

use wardline_core::keys::{generate_signing_key, signing_key_from_seed_hex, signing_key_to_seed_hex};
use wardline_proxy::{now_secs, router, AppState};

#[tokio::main]
async fn main() {
    let port: u16 = std::env::var("WARDLINE_PORT").ok().and_then(|p| p.parse().ok()).unwrap_or(8080);
    let root_dids: Vec<String> = std::env::var("WARDLINE_ROOT_DIDS")
        .unwrap_or_default()
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect();
    if root_dids.is_empty() {
        eprintln!("WARDLINE_ROOT_DIDS must list at least one pinned root operator did:key");
        std::process::exit(2);
    }
    let seed = std::env::var("WARDLINE_PROXY_KEY_HEX")
        .or_else(|_| std::env::var("WARDLINE_OPERATOR_KEY"))
        .ok();
    let operator_key = match seed {
        Some(seed) => signing_key_from_seed_hex(&seed).expect("invalid WARDLINE_PROXY_KEY_HEX hex seed"),
        None => {
            let key = generate_signing_key();
            eprintln!(
                "WARDLINE_PROXY_KEY_HEX not set; generated ephemeral operator key (seed hex): {}",
                signing_key_to_seed_hex(&key)
            );
            key
        }
    };
    let spool_addr = std::env::var("WARDLINE_SPOOL_ADDR").ok().or(Some("127.0.0.1:7745".to_string()));

    // WARDLINE_MCP_SERVERS=server-a=https://mcp.example.com/rpc,server-b=http://10.0.0.1:3000/mcp
    let mcp_servers: std::collections::HashMap<String, String> = std::env::var("WARDLINE_MCP_SERVERS")
        .unwrap_or_default()
        .split(',')
        .filter(|s| !s.is_empty())
        .filter_map(|pair| {
            let (k, v) = pair.split_once('=')?;
            Some((k.trim().to_string(), v.trim().to_string()))
        })
        .collect();
    let mcp_allow_private = std::env::var("WARDLINE_MCP_ALLOW_PRIVATE").ok().as_deref() == Some("1");
    if mcp_allow_private {
        eprintln!("WARNING: WARDLINE_MCP_ALLOW_PRIVATE=1 — private/loopback MCP upstreams allowed (dev/test only)");
    }

    let mut app = AppState::new(root_dids, operator_key, spool_addr).with_mcp_servers(mcp_servers, mcp_allow_private);
    // durable revocations / epoch watermarks
    if let Some(path) = std::env::var("WARDLINE_CRL_FILE").ok().filter(|s| !s.is_empty()) {
        let path = std::path::PathBuf::from(path);
        let snapshot = wardline_proxy::crl::load_snapshot(&path).unwrap_or_else(|e| {
            eprintln!("{e}");
            std::process::exit(2);
        });
        app.store.restore(&snapshot);
        app.crl_persist_path = Some(path);
    }
    // CRL source: local watermark, or a signed feed from a control plane
    let source = match std::env::var("WARDLINE_CRL_SYNC_URL").ok().filter(|s| !s.is_empty()) {
        Some(url) => {
            app.crl_source = url.clone();
            wardline_proxy::crl::CrlSource::Remote {
                url,
                bearer: std::env::var("WARDLINE_CONTROL_PLANE_TOKEN").ok().filter(|s| !s.is_empty()),
            }
        }
        None => wardline_proxy::crl::CrlSource::Local,
    };
    let state = Arc::new(app);
    if matches!(source, wardline_proxy::crl::CrlSource::Local) {
        state.store.note_sync(now_secs());
    }
    tokio::spawn(wardline_proxy::crl::run_sync_loop(
        Arc::clone(&state),
        source,
        std::time::Duration::from_secs(30),
    ));

    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port)).await.expect("bind failed");
    eprintln!("wardline-proxy listening on 0.0.0.0:{port}");
    axum::serve(listener, router(state)).await.expect("server failed");
}

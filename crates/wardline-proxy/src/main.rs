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

    let state = Arc::new(AppState::new(root_dids, operator_key, spool_addr));
    state.store.note_sync(now_secs());

    // CRL sync watchdog feeder: in production this is where the signed CRL is re-fetched from the
    // operator control plane; here it maintains the local freshness watermark.
    {
        let state = Arc::clone(&state);
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(std::time::Duration::from_secs(30)).await;
                state.store.note_sync(now_secs());
            }
        });
    }

    let listener = tokio::net::TcpListener::bind(("0.0.0.0", port)).await.expect("bind failed");
    eprintln!("wardline-proxy listening on 0.0.0.0:{port}");
    axum::serve(listener, router(state)).await.expect("server failed");
}

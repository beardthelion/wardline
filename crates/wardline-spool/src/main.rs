//! wardline-spool binary: asynchronous provenance spooler and ANS-104 packager.

use std::path::PathBuf;

use tokio::net::{TcpListener, UnixListener};

use wardline_core::keys::{generate_signing_key, signing_key_from_seed_hex, signing_key_to_seed_hex};
use wardline_spool::server::{serve_tcp, serve_uds};
use wardline_spool::Spooler;

#[tokio::main]
async fn main() {
    let spool_dir = std::env::var("WARDLINE_SPOOL_DIR").unwrap_or_else(|_| "./spool".to_string());
    let spool_dir = PathBuf::from(spool_dir);
    std::fs::create_dir_all(&spool_dir).expect("cannot create spool dir");

    let signing_key = match std::env::var("WARDLINE_SPOOL_KEY") {
        Ok(seed) => signing_key_from_seed_hex(&seed).expect("invalid WARDLINE_SPOOL_KEY hex seed"),
        Err(_) => {
            let key = generate_signing_key();
            eprintln!(
                "WARDLINE_SPOOL_KEY not set; generated ephemeral spool key (seed hex): {}",
                signing_key_to_seed_hex(&key)
            );
            key
        }
    };

    let bundler_url = std::env::var("WARDLINE_BUNDLER_URL").ok().filter(|s| !s.is_empty());
    if bundler_url.is_none() {
        eprintln!("WARDLINE_BUNDLER_URL not set: running in dry-run mode, ANS-104 items are written to the spool dir");
    }

    let spool = Spooler::new(&spool_dir, signing_key, bundler_url);

    let listen = std::env::var("WARDLINE_SPOOL_LISTEN").unwrap_or_else(|_| "127.0.0.1:7745".to_string());
    let uds_path = std::env::var("WARDLINE_SPOOL_UDS").ok().filter(|s| !s.is_empty());

    eprintln!("wardline-spool writing CAR files to {}", spool_dir.display());

    if let Some(path) = uds_path {
        let _ = std::fs::remove_file(&path);
        let listener = UnixListener::bind(&path).expect("cannot bind unix socket");
        eprintln!("wardline-spool listening on unix:{path}");
        serve_uds(spool, listener).await.expect("uds server failed");
    } else {
        let listener = TcpListener::bind(&listen).await.expect("cannot bind tcp listener");
        eprintln!("wardline-spool listening on {listen}");
        serve_tcp(spool, listener).await.expect("tcp server failed");
    }
}

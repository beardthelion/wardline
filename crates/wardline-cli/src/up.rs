//! `wardline up`: run the gateway (proxy + spooler) in one process from `wardline.toml`.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde_json::json;

use wardline_core::attenuation::UcanToken;
use wardline_core::keys::did_for_signing_key;
use wardline_proxy::crl::{self, CrlSource};
use wardline_proxy::{router, AppState};
use wardline_spool::server::serve_tcp;
use wardline_spool::Spooler;

use crate::config::{default_home, WardlineConfig};
use crate::init::{current_epoch, mint_agent_ucan, write_private};
use crate::{load_signing_key, now_secs, CmdError};

#[derive(clap::Args, Debug)]
pub struct UpArgs {
    /// wardline home directory (default: $WARDLINE_HOME or ~/.wardline)
    #[arg(long)]
    pub home: Option<PathBuf>,
}

/// Why the on-disk agent UCAN must be re-minted, if it must.
pub fn remint_reason(
    token: Option<&UcanToken>,
    cfg: &WardlineConfig,
    root_did: &str,
    agent_did: &str,
    epoch: u64,
    now: u64,
) -> Option<String> {
    let Some(t) = token else { return Some("agent UCAN missing or unreadable".into()) };
    if t.iss != root_did {
        return Some("agent UCAN was not issued by the configured root".into());
    }
    if t.aud != agent_did {
        return Some("agent UCAN audience is not the configured agent key".into());
    }
    if wardline_core::chain::verify_token_signature(t).is_err() {
        return Some("agent UCAN signature invalid".into());
    }
    let refresh_window = (cfg.identity.ucan_ttl_secs / 10).max(3600).min(cfg.identity.ucan_ttl_secs / 2);
    if t.exp <= now + refresh_window {
        return Some("agent UCAN expires soon".into());
    }
    if t.nnc_epoch().unwrap_or(0) < epoch {
        return Some(format!("agent UCAN epoch is below the root watermark {epoch}"));
    }
    if t.att != cfg.agent_capabilities() {
        return Some("policy in wardline.toml changed".into());
    }
    None
}

pub fn read_token(path: &Path) -> Option<UcanToken> {
    std::fs::read(path).ok().and_then(|b| serde_json::from_slice(&b).ok())
}

/// Re-mint the agent UCAN if needed; returns the reason when it did.
pub fn ensure_agent_ucan(
    cfg: &WardlineConfig,
    home: &Path,
    root_key: &ed25519_dalek::SigningKey,
    agent_did: &str,
) -> Result<Option<String>, String> {
    let root_did = did_for_signing_key(root_key);
    let path = cfg.resolve(home, &cfg.identity.agent_ucan);
    let epoch = current_epoch(cfg, home, &root_did);
    let reason = remint_reason(read_token(&path).as_ref(), cfg, &root_did, agent_did, epoch, now_secs());
    if reason.is_some() {
        let token = mint_agent_ucan(cfg, root_key, agent_did, epoch);
        let mut bytes = serde_json::to_vec_pretty(&token).map_err(|e| e.to_string())?;
        bytes.push(b'\n');
        write_private(&path, &bytes)?;
    }
    Ok(reason)
}

pub async fn cmd_up(args: UpArgs, json_mode: bool) -> Result<(), CmdError> {
    let home = args.home.unwrap_or_else(default_home);
    let cfg = WardlineConfig::load(&home)?;
    let load = |rel: &str| load_signing_key(&cfg.resolve(&home, rel).display().to_string());
    let root_key = load(&cfg.identity.root_key)?;
    let agent_key = load(&cfg.identity.agent_key)?;
    let proxy_key = load(&cfg.identity.proxy_key)?;
    let root_did = did_for_signing_key(&root_key);
    let agent_did = did_for_signing_key(&agent_key);
    let proxy_did = did_for_signing_key(&proxy_key);

    if let Some(reason) = ensure_agent_ucan(&cfg, &home, &root_key, &agent_did)? {
        eprintln!("wardline: re-minted agent UCAN ({reason})");
    }

    // spooler: only receipts signed by this gateway's proxy key are accepted
    let spool_dir = cfg.resolve(&home, &cfg.spool.dir);
    std::fs::create_dir_all(&spool_dir).map_err(|e| format!("cannot create {}: {e}", spool_dir.display()))?;
    let bundler = Some(cfg.spool.bundler_url.clone()).filter(|s| !s.is_empty());
    let spool = Spooler::with_trusted(&spool_dir, proxy_key.clone(), bundler, vec![proxy_did.clone()]);
    let spool_listener = tokio::net::TcpListener::bind(&cfg.spool.listen)
        .await
        .map_err(|e| format!("cannot bind spool listener {}: {e}", cfg.spool.listen))?;
    tokio::spawn(async move {
        if let Err(e) = serve_tcp(spool, spool_listener).await {
            eprintln!("wardline: spool listener failed: {e}");
        }
    });

    // proxy state
    let mut state = AppState::new(vec![root_did.clone()], proxy_key, Some(cfg.spool.listen.clone()));
    state.max_resp_kb = cfg.proxy.max_resp_kb;
    state.mcp_arg_guard = cfg.egress.inspect_tool_args;
    let crl_path = cfg.resolve(&home, &cfg.proxy.crl_file);
    state.store.restore(&crl::load_snapshot(&crl_path)?);
    state.crl_persist_path = Some(crl_path);
    for (id, server) in &cfg.servers {
        server.validate().map_err(|e| format!("[servers.{id}] {e}"))?;
        state = state.with_stdio_server_limits(id, server.stdio_config(), server.stdio_limits());
        if let Some(policy) = server.arg_policy(cfg.egress.inspect_tool_args)? {
            state = state.with_arg_policy(id, policy);
        }
    }
    let source = if cfg.control_plane.crl_sync_url.is_empty() {
        CrlSource::Local
    } else {
        state.crl_source = cfg.control_plane.crl_sync_url.clone();
        CrlSource::Remote {
            url: cfg.control_plane.crl_sync_url.clone(),
            bearer: std::env::var(&cfg.control_plane.api_key_env).ok().filter(|s| !s.is_empty()),
        }
    };
    if !cfg.control_plane.policy_url.is_empty() {
        eprintln!("wardline: control_plane.policy_url is reserved and not applied by the OSS gateway");
    }
    let state = Arc::new(state);
    if matches!(source, CrlSource::Local) {
        state.store.note_sync(now_secs());
    }
    tokio::spawn(crl::run_sync_loop(
        Arc::clone(&state),
        source,
        Duration::from_secs(cfg.control_plane.sync_interval_secs.max(1)),
    ));

    // keep the agent delegation fresh (expiry, epoch bumps)
    {
        let cfg = cfg.clone();
        let home = home.clone();
        let agent_did = agent_did.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(Duration::from_secs(60)).await;
                match ensure_agent_ucan(&cfg, &home, &root_key, &agent_did) {
                    Ok(Some(reason)) => eprintln!("wardline: re-minted agent UCAN ({reason})"),
                    Ok(None) => {}
                    Err(e) => eprintln!("wardline: agent UCAN refresh failed: {e}"),
                }
            }
        });
    }

    let listener = tokio::net::TcpListener::bind(&cfg.proxy.listen)
        .await
        .map_err(|e| format!("cannot bind proxy listener {}: {e}", cfg.proxy.listen))?;
    let ready = json!({
        "ok": true,
        "event": "ready",
        "proxy_url": cfg.proxy_url(),
        "spool_listen": cfg.spool.listen,
        "spool_dir": spool_dir.display().to_string(),
        "root_did": root_did,
        "agent_did": agent_did,
        "proxy_did": proxy_did,
        "servers": cfg.servers.keys().collect::<Vec<_>>(),
        "crl_source": state.crl_source,
    });
    if json_mode {
        println!("{ready}");
    } else {
        println!(
            "wardline gateway up: proxy {} | spool {} -> {} | servers: {}",
            cfg.proxy_url(),
            cfg.spool.listen,
            spool_dir.display(),
            if cfg.servers.is_empty() { "(none)".to_string() } else { cfg.servers.keys().cloned().collect::<Vec<_>>().join(", ") }
        );
    }
    axum::serve(listener, router(state))
        .with_graceful_shutdown(async {
            let _ = tokio::signal::ctrl_c().await;
        })
        .await
        .map_err(|e| format!("proxy server failed: {e}"))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use wardline_core::keys::generate_signing_key;

    #[test]
    fn remint_triggers() {
        let mut cfg: WardlineConfig = toml::from_str("").unwrap();
        let root = generate_signing_key();
        let agent = did_for_signing_key(&generate_signing_key());
        let root_did = did_for_signing_key(&root);
        let now = now_secs();
        let token = mint_agent_ucan(&cfg, &root, &agent, 0);
        assert_eq!(remint_reason(Some(&token), &cfg, &root_did, &agent, 0, now), None);
        assert!(remint_reason(None, &cfg, &root_did, &agent, 0, now).is_some());
        // epoch bump revokes the on-disk token
        assert!(remint_reason(Some(&token), &cfg, &root_did, &agent, 1, now).unwrap().contains("epoch"));
        // a different agent key
        assert!(remint_reason(Some(&token), &cfg, &root_did, "did:key:z6Mkother", 0, now).is_some());
        // near expiry
        assert!(remint_reason(Some(&token), &cfg, &root_did, &agent, 0, token.exp - 10).unwrap().contains("expires"));
        // policy edits
        cfg.servers.insert("x".into(), crate::config::ServerConfig { command: "x".into(), tools: vec!["*".into()], ..Default::default() });
        assert!(remint_reason(Some(&token), &cfg, &root_did, &agent, 0, now).unwrap().contains("policy"));
    }
}

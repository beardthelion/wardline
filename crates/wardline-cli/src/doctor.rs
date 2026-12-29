//! `wardline doctor`: verify configuration, keys, the agent delegation, the running gateway, the
//! fail-closed CRL watchdog, the spool, and wrapped servers.

use std::path::{Path, PathBuf};
use std::time::Duration;

use serde_json::{json, Value};

use wardline_core::keys::did_for_signing_key;
use wardline_core::revocation::LONG_TTL_THRESHOLD_SECS;

use crate::config::{default_home, WardlineConfig};
use crate::init::current_epoch;
use crate::up::read_token;
use crate::{load_signing_key, now_secs, CmdError, CmdOutput};

#[derive(clap::Args, Debug)]
pub struct DoctorArgs {
    /// wardline home directory (default: $WARDLINE_HOME or ~/.wardline)
    #[arg(long)]
    pub home: Option<PathBuf>,
}

struct Checks(Vec<Value>);

impl Checks {
    fn push(&mut self, name: &str, status: &str, detail: impl Into<String>, fix: Option<&str>) {
        let mut c = json!({ "name": name, "status": status, "detail": detail.into() });
        if let Some(f) = fix {
            c["fix"] = json!(f);
        }
        self.0.push(c);
    }
    fn pass(&mut self, name: &str, detail: impl Into<String>) {
        self.push(name, "pass", detail, None);
    }
    fn warn(&mut self, name: &str, detail: impl Into<String>, fix: &str) {
        self.push(name, "warn", detail, Some(fix));
    }
    fn fail(&mut self, name: &str, detail: impl Into<String>, fix: &str) {
        self.push(name, "fail", detail, Some(fix));
    }
}

#[cfg(unix)]
fn mode_of(path: &Path) -> Option<u32> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(path).ok().map(|m| m.permissions().mode() & 0o777)
}

#[cfg(not(unix))]
fn mode_of(_path: &Path) -> Option<u32> {
    None
}

fn command_resolvable(cmd: &str, cwd: Option<&str>) -> bool {
    let expanded = wardline_proxy::upstream::expand_env_refs(cmd);
    let p = Path::new(&expanded);
    if p.components().count() > 1 {
        let full = if p.is_absolute() { p.to_path_buf() } else { Path::new(cwd.unwrap_or(".")).join(p) };
        return full.exists();
    }
    std::env::var_os("PATH")
        .map(|paths| {
            std::env::split_paths(&paths).any(|dir| {
                let c = dir.join(&expanded);
                c.is_file() || (cfg!(windows) && dir.join(format!("{expanded}.exe")).is_file())
            })
        })
        .unwrap_or(false)
}

pub async fn cmd_doctor(args: DoctorArgs) -> Result<CmdOutput, CmdError> {
    let home = args.home.unwrap_or_else(default_home);
    let mut checks = Checks(Vec::new());
    let now = now_secs();

    let cfg = match WardlineConfig::load(&home) {
        Ok(c) => {
            checks.pass("config", format!("{} parsed", home.join("wardline.toml").display()));
            Some(c)
        }
        Err(e) => {
            checks.fail("config", e, "run `wardline init --non-interactive`");
            None
        }
    };

    if let Some(cfg) = &cfg {
        // keys
        let mut dids = std::collections::BTreeMap::new();
        for (role, rel) in [("root", &cfg.identity.root_key), ("agent", &cfg.identity.agent_key), ("proxy", &cfg.identity.proxy_key)] {
            let path = cfg.resolve(&home, rel);
            let name = format!("key.{role}");
            match load_signing_key(&path.display().to_string()) {
                Ok(k) => {
                    let did = did_for_signing_key(&k);
                    match mode_of(&path) {
                        Some(m) if m & 0o077 != 0 => checks.warn(&name, format!("{did} but file mode is {m:o}"), &format!("chmod 600 {}", path.display())),
                        _ => checks.pass(&name, did.clone()),
                    }
                    dids.insert(role, did);
                }
                Err(e) => checks.fail(&name, e, "re-run `wardline init` to generate missing keys"),
            }
        }

        // agent delegation
        let ucan_path = cfg.resolve(&home, &cfg.identity.agent_ucan);
        match (read_token(&ucan_path), dids.get("root"), dids.get("agent")) {
            (None, _, _) => checks.fail("agent_ucan", format!("{} missing or unreadable", ucan_path.display()), "run `wardline up` (re-mints automatically) or `wardline init`"),
            (Some(t), Some(root), Some(agent)) => {
                let chain = wardline_core::verify_chain(&t, &[], std::slice::from_ref(root), now);
                if let Err(e) = chain {
                    checks.fail("agent_ucan", format!("chain verification failed: {e}"), "run `wardline up` to re-mint");
                } else if &t.aud != agent {
                    checks.fail("agent_ucan", "audience is not the agent key", "run `wardline up` to re-mint");
                } else {
                    let left = t.exp.saturating_sub(now);
                    if left < 24 * 3600 {
                        checks.warn("agent_ucan", format!("valid, but expires in {}h", left / 3600), "`wardline up` refreshes it automatically while running");
                    } else {
                        checks.pass("agent_ucan", format!("cid {} valid for {}d, {} capabilities", t.cid(), left / 86400, t.att.len()));
                    }
                    if t.att != cfg.agent_capabilities() {
                        checks.warn("policy_sync", "wardline.toml policy differs from the minted UCAN", "restart `wardline up` to re-mint from the current policy");
                    } else {
                        checks.pass("policy_sync", "minted UCAN matches wardline.toml policy");
                    }
                    let watermark = current_epoch(cfg, &home, root);
                    let epoch = t.nnc_epoch().unwrap_or(0);
                    if epoch < watermark {
                        checks.fail("epoch", format!("token epoch {epoch} < root watermark {watermark}: revoked"), "restart `wardline up` to re-mint at the current epoch");
                    } else {
                        checks.pass("epoch", format!("token epoch {epoch} >= watermark {watermark}"));
                    }
                }
            }
            _ => checks.fail("agent_ucan", "cannot verify without root and agent keys", "fix the key errors above"),
        }

        // running gateway
        let client = reqwest::Client::builder().timeout(Duration::from_secs(3)).build().map_err(|e| e.to_string())?;
        match client.get(format!("{}/health", cfg.proxy_url())).send().await {
            Ok(resp) if resp.status().is_success() => {
                let h: Value = resp.json().await.unwrap_or(json!({}));
                checks.pass("proxy", format!("{} reachable (v{})", cfg.proxy_url(), h["version"].as_str().unwrap_or("?")));
                if h["egress_block_private"] == true {
                    checks.pass("ssrf_guard", "net:// egress blocks private/link-local/metadata ranges with socket pinning");
                } else {
                    checks.fail("ssrf_guard", "proxy reports private egress allowed", "this gateway build is unsafe; use a release build of wardline");
                }
                if h["mcp_arg_guard"] == true {
                    checks.pass("tool_arg_guard", "MCP tool arguments scanned for non-public URLs");
                } else {
                    checks.warn("tool_arg_guard", "MCP tool-argument egress scanning is off", "set [egress] inspect_tool_args = true");
                }
                let age = h["crl_sync_age_secs"].as_u64().unwrap_or(u64::MAX);
                let stale_after = h["crl_stale_after_secs"].as_u64().unwrap_or(120);
                if age > stale_after {
                    checks.fail("crl_watchdog", format!("CRL sync is {age}s old (> {stale_after}s): delegations with TTL > {LONG_TTL_THRESHOLD_SECS}s are being rejected"), "check control_plane.crl_sync_url reachability and its token");
                } else {
                    checks.pass("crl_watchdog", format!("CRL synced {age}s ago from {} (fails closed after {stale_after}s)", h["crl_source"].as_str().unwrap_or("?")));
                }
                let served: Vec<String> = h["mcp_servers"].as_array().map(|a| a.iter().filter_map(|v| v.as_str().map(str::to_string)).collect()).unwrap_or_default();
                let configured: Vec<String> = cfg.servers.keys().cloned().collect();
                if served != configured {
                    checks.warn("proxy_servers", format!("proxy serves {served:?}, config has {configured:?}"), "restart `wardline up`");
                } else {
                    checks.pass("proxy_servers", format!("{} server(s) routed", served.len()));
                }
                if h["spool_connected"] == true {
                    checks.pass("spool_link", "proxy has delivered receipts to the spool");
                } else {
                    checks.warn("spool_link", "no receipt delivered yet (normal before the first tool call)", "make a tool call, then re-run doctor");
                }
            }
            Ok(resp) => checks.fail("proxy", format!("{} returned {}", cfg.proxy_url(), resp.status()), "restart `wardline up`"),
            Err(_) => checks.fail("proxy", format!("{} unreachable", cfg.proxy_url()), "start the gateway with `wardline up`"),
        }

        // spool
        let spool_dir = cfg.resolve(&home, &cfg.spool.dir);
        let probe = spool_dir.join(".doctor-probe");
        match std::fs::write(&probe, b"ok") {
            Ok(()) => {
                let _ = std::fs::remove_file(&probe);
                let cars = std::fs::read_dir(&spool_dir).map(|d| d.filter_map(Result::ok).filter(|e| e.path().extension().is_some_and(|x| x == "car")).count()).unwrap_or(0);
                checks.pass("spool_dir", format!("{} writable, {cars} session archive(s)", spool_dir.display()));
            }
            Err(e) => checks.fail("spool_dir", format!("{} not writable: {e}", spool_dir.display()), "fix permissions or [spool] dir"),
        }
        match tokio::time::timeout(Duration::from_secs(2), tokio::net::TcpStream::connect(&cfg.spool.listen)).await {
            Ok(Ok(_)) => checks.pass("spool_listener", format!("{} accepting receipts", cfg.spool.listen)),
            _ => checks.fail("spool_listener", format!("{} not accepting connections", cfg.spool.listen), "start the gateway with `wardline up`"),
        }

        // wrapped servers
        if cfg.servers.is_empty() {
            checks.warn("servers", "no MCP servers wrapped", "run `wardline init --config <mcp.json>`");
        }
        for (id, s) in &cfg.servers {
            let name = format!("server.{id}");
            if let Err(e) = s.validate() {
                checks.fail(&name, format!("invalid settings: {e}"), &format!("fix [servers.{id}] in wardline.toml"));
                continue;
            }
            if command_resolvable(&s.command, s.cwd.as_deref()) {
                let scope = if s.tools.iter().any(|t| t == "*") { "all tools".to_string() } else { format!("tools {:?}", s.tools) };
                let limits = s.stdio_limits();
                let guard = match (s.inspect_tool_args.unwrap_or(cfg.egress.inspect_tool_args), s.allow_arg_hosts.is_empty()) {
                    (false, _) => "arg guard off".to_string(),
                    (true, true) => "arg guard on".to_string(),
                    (true, false) => format!("arg guard on, allows {:?}", s.allow_arg_hosts),
                };
                checks.pass(
                    &name,
                    format!("`{}` found; {scope}; {guard}; timeout {}s x{}", s.command, limits.timeout.as_secs(), limits.max_concurrency),
                );
            } else {
                checks.warn(&name, format!("command `{}` not found on PATH", s.command), "install it or use an absolute path in wardline.toml");
            }
        }

        // control plane hook
        if cfg.control_plane.crl_sync_url.is_empty() {
            checks.pass("control_plane", "local-only (no remote CRL or policy endpoint configured)");
        } else if std::env::var(&cfg.control_plane.api_key_env).map(|v| v.is_empty()).unwrap_or(true) {
            checks.warn("control_plane", format!("crl_sync_url set but ${} is empty", cfg.control_plane.api_key_env), "export the control-plane token before `wardline up`");
        } else {
            checks.pass("control_plane", format!("CRL feed {}", cfg.control_plane.crl_sync_url));
        }
    }

    let fails = checks.0.iter().filter(|c| c["status"] == "fail").count();
    let warns = checks.0.iter().filter(|c| c["status"] == "warn").count();
    let out = json!({ "ok": fails == 0, "home": home.display().to_string(), "fails": fails, "warns": warns, "checks": checks.0 });
    let mut human = String::new();
    for c in &checks.0 {
        let mark = match c["status"].as_str() { Some("pass") => "ok  ", Some("warn") => "warn", _ => "FAIL" };
        human.push_str(&format!("[{mark}] {:<16} {}\n", c["name"].as_str().unwrap_or(""), c["detail"].as_str().unwrap_or("")));
        if c["status"] != "pass" {
            if let Some(f) = c["fix"].as_str() {
                human.push_str(&format!("       fix: {f}\n"));
            }
        }
    }
    human.push_str(&format!("\n{fails} failure(s), {warns} warning(s)\n"));
    if fails > 0 {
        return Err(CmdError { msg: format!("{fails} doctor check(s) failed"), details: Some(out), human: Some(human) });
    }
    Ok(CmdOutput { json: out, human })
}

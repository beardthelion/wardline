//! `wardline init`: detect MCP client configs, create a local identity and least-privilege
//! policy, and rewrite stdio MCP server entries to route through the gateway.

use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use wardline_core::attenuation::UcanToken;
use wardline_core::chain::sign_token;
use wardline_core::keys::{did_for_signing_key, generate_signing_key, signing_key_to_seed_hex};

use crate::config::{
    default_home, default_policy, home_dir, render_config, ServerConfig, WardlineConfig, CONFIG_FILE,
};
use crate::ojson::OJson;
use crate::{load_signing_key, now_secs, random_uuid, CmdError, CmdOutput};

#[derive(clap::Args, Debug)]
pub struct InitArgs {
    /// MCP client config to wrap (repeatable). Default: auto-detect Claude Code, Claude Desktop,
    /// Cursor and ./mcp.json
    #[arg(long)]
    pub config: Vec<PathBuf>,
    /// wardline home directory (default: $WARDLINE_HOME or ~/.wardline)
    #[arg(long)]
    pub home: Option<PathBuf>,
    /// Only wrap these server names (repeatable). Default: every stdio server found
    #[arg(long)]
    pub server: Vec<String>,
    /// Never prompt; apply safe defaults
    #[arg(long)]
    pub non_interactive: bool,
    /// Print the plan and diffs without writing anything
    #[arg(long)]
    pub dry_run: bool,
    /// Gateway listen address written to wardline.toml (first init only)
    #[arg(long)]
    pub listen: Option<String>,
    /// Spooler listen address written to wardline.toml (first init only)
    #[arg(long)]
    pub spool_listen: Option<String>,
    /// Agent UCAN lifetime in seconds (default 30 days)
    #[arg(long)]
    pub ttl: Option<u64>,
    /// Restrict a server to named tools, e.g. `--allow-tools github=search_issues,get_issue`
    /// (repeatable). Servers without this flag get every tool (`["*"]`)
    #[arg(long, value_name = "SERVER=TOOL,TOOL")]
    pub allow_tools: Vec<String>,
    /// `wardline` binary that rewritten entries run (default: this binary). Entries already
    /// wrapped for this home are re-pointed at it
    #[arg(long, value_name = "PATH")]
    pub wardline_bin: Option<PathBuf>,
}

/// True for binaries inside a cargo build directory (`.../target/debug/wardline`), which
/// `cargo clean` or a rebuild can remove or replace.
pub fn is_build_artifact(bin: &Path) -> bool {
    let parts: Vec<&str> = bin.iter().filter_map(|c| c.to_str()).collect();
    parts.windows(2).any(|w| w[0] == "target" && matches!(w[1], "debug" | "release"))
        || parts.windows(3).any(|w| w[0] == "target" && matches!(w[2], "debug" | "release"))
}

fn parse_allow_tools(specs: &[String]) -> Result<BTreeMap<String, Vec<String>>, String> {
    let mut out = BTreeMap::new();
    for spec in specs {
        let (server, tools) = spec
            .split_once('=')
            .ok_or_else(|| format!("--allow-tools '{spec}' must look like server=tool1,tool2"))?;
        let tools: Vec<String> = tools.split(',').map(|t| t.trim().to_string()).filter(|t| !t.is_empty()).collect();
        if tools.is_empty() {
            return Err(format!("--allow-tools '{spec}' lists no tools"));
        }
        out.insert(server.trim().to_string(), tools);
    }
    Ok(out)
}

/// One detected MCP client config file and where its server maps live.
#[derive(Debug, Clone)]
pub struct DetectedConfig {
    pub client: &'static str,
    pub path: PathBuf,
    /// JSON key paths of `mcpServers`-shaped maps inside the file.
    pub scopes: Vec<Vec<String>>,
    /// Directory relative commands should run from (project-scoped configs).
    pub project_dir: Option<PathBuf>,
}

fn claude_desktop_path() -> PathBuf {
    let home = home_dir();
    if cfg!(target_os = "macos") {
        home.join("Library/Application Support/Claude/claude_desktop_config.json")
    } else if cfg!(target_os = "windows") {
        std::env::var_os("APPDATA")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join("AppData/Roaming"))
            .join("Claude/claude_desktop_config.json")
    } else {
        std::env::var_os("XDG_CONFIG_HOME")
            .map(PathBuf::from)
            .unwrap_or_else(|| home.join(".config"))
            .join("Claude/claude_desktop_config.json")
    }
}

fn servers_scope() -> Vec<String> {
    vec!["mcpServers".to_string()]
}

/// Classify a config file named explicitly with `--config`.
pub fn classify(path: &Path, cwd: &Path) -> DetectedConfig {
    let name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let parent = path.parent().map(Path::to_path_buf);
    match name {
        ".claude.json" => DetectedConfig {
            client: "claude-code",
            path: path.to_path_buf(),
            scopes: vec![servers_scope(), vec!["projects".into(), cwd.display().to_string(), "mcpServers".into()]],
            project_dir: None,
        },
        ".mcp.json" => DetectedConfig { client: "claude-code-project", path: path.to_path_buf(), scopes: vec![servers_scope()], project_dir: parent },
        "claude_desktop_config.json" => DetectedConfig { client: "claude-desktop", path: path.to_path_buf(), scopes: vec![servers_scope()], project_dir: None },
        _ => {
            let in_cursor = parent.as_ref().and_then(|p| p.file_name()).and_then(|n| n.to_str()) == Some(".cursor");
            if in_cursor {
                let global = parent.as_ref().and_then(|p| p.parent()) == Some(home_dir().as_path());
                DetectedConfig {
                    client: if global { "cursor" } else { "cursor-project" },
                    path: path.to_path_buf(),
                    scopes: vec![servers_scope()],
                    project_dir: if global { None } else { parent.and_then(|p| p.parent().map(Path::to_path_buf)) },
                }
            } else {
                DetectedConfig { client: "mcp-json", path: path.to_path_buf(), scopes: vec![servers_scope()], project_dir: parent }
            }
        }
    }
}

/// Standard config locations that exist on this machine.
pub fn detect(cwd: &Path) -> Vec<DetectedConfig> {
    let home = home_dir();
    let candidates = [
        home.join(".claude.json"),
        cwd.join(".mcp.json"),
        claude_desktop_path(),
        home.join(".cursor/mcp.json"),
        cwd.join(".cursor/mcp.json"),
        cwd.join("mcp.json"),
    ];
    let mut seen = Vec::new();
    let mut out = Vec::new();
    for c in candidates {
        if c.is_file() && !seen.iter().any(|s: &PathBuf| same_path(s, &c)) {
            seen.push(c.clone());
            out.push(classify(&c, cwd));
        }
    }
    out
}

/// Server ids become `mcp://<id>/` URIs: restrict to a safe character set.
pub fn sanitize_id(name: &str) -> String {
    let s: String = name
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.' { c } else { '-' })
        .collect();
    let s = s.trim_matches(|c| c == '-' || c == '.').to_string();
    if s.is_empty() || s == ".." {
        "server".to_string()
    } else {
        s
    }
}

pub(crate) fn is_wrapped(entry: &OJson) -> bool {
    let cmd = entry.get("command").and_then(OJson::as_str).unwrap_or("");
    let base = Path::new(cmd).file_stem().and_then(|n| n.to_str()).unwrap_or("");
    let args = entry.get("args").and_then(OJson::str_array).unwrap_or_default();
    base.starts_with("wardline") && args.first().map(String::as_str) == Some("mcp-stdio")
}

pub(crate) fn scope_map<'a>(doc: &'a OJson, scope: &[String]) -> Option<&'a OJson> {
    scope.iter().try_fold(doc, |node, key| node.get(key))
}

pub(crate) fn scope_map_mut<'a>(doc: &'a mut OJson, scope: &[String]) -> Option<&'a mut OJson> {
    let mut node = doc;
    for key in scope {
        node = node.get_mut(key)?;
    }
    Some(node)
}

/// Replace every server env value with a placeholder so diffs and plans never print secrets.
pub(crate) fn redact(doc: &OJson, scopes: &[Vec<String>]) -> OJson {
    let mut copy = doc.clone();
    for scope in scopes {
        if let Some(OJson::Object(entries)) = scope_map_mut(&mut copy, scope) {
            for (_, entry) in entries.iter_mut() {
                if let Some(OJson::Object(env)) = entry.get_mut("env") {
                    for (_, v) in env.iter_mut() {
                        *v = OJson::String("<redacted>".into());
                    }
                }
            }
        }
    }
    copy
}

/// Minimal line diff: common prefix/suffix trimmed, one hunk with two lines of context.
pub fn line_diff(path: &str, before: &str, after: &str) -> String {
    let a: Vec<&str> = before.lines().collect();
    let b: Vec<&str> = after.lines().collect();
    if a == b {
        return String::new();
    }
    let mut pre = 0;
    while pre < a.len() && pre < b.len() && a[pre] == b[pre] {
        pre += 1;
    }
    let mut suf = 0;
    while suf < a.len() - pre && suf < b.len() - pre && a[a.len() - 1 - suf] == b[b.len() - 1 - suf] {
        suf += 1;
    }
    let ctx_start = pre.saturating_sub(2);
    let ctx_end_a = (a.len() - suf + 2).min(a.len());
    let mut out = format!("--- {path}\n+++ {path} (wardline)\n@@ -{} +{} @@\n", ctx_start + 1, ctx_start + 1);
    for line in &a[ctx_start..pre] {
        out.push_str(&format!(" {line}\n"));
    }
    for line in &a[pre..a.len() - suf] {
        out.push_str(&format!("-{line}\n"));
    }
    for line in &b[pre..b.len() - suf] {
        out.push_str(&format!("+{line}\n"));
    }
    for line in &a[a.len() - suf..ctx_end_a] {
        out.push_str(&format!(" {line}\n"));
    }
    out
}

/// Mint the root -> agent delegation from the configured policy.
pub fn mint_agent_ucan(
    cfg: &WardlineConfig,
    root_key: &ed25519_dalek::SigningKey,
    agent_did: &str,
    epoch: u64,
) -> UcanToken {
    let now = now_secs();
    let mut token = UcanToken {
        ucv: "0.10.0".into(),
        iss: did_for_signing_key(root_key),
        aud: agent_did.to_string(),
        nbf: now.saturating_sub(5),
        exp: now + cfg.identity.ucan_ttl_secs,
        nnc: Some(format!("epoch:{epoch}:{}", random_uuid())),
        att: cfg.agent_capabilities(),
        fct: Default::default(),
        prf: vec![],
        sig: String::new(),
    };
    sign_token(&mut token, root_key);
    token
}

/// The root's current epoch watermark from the persisted CRL, so freshly minted tokens are
/// never born revoked.
pub fn current_epoch(cfg: &WardlineConfig, home: &Path, root_did: &str) -> u64 {
    wardline_proxy::crl::load_snapshot(&cfg.resolve(home, &cfg.proxy.crl_file))
        .ok()
        .and_then(|s| s.min_epochs.get(root_did).copied())
        .unwrap_or(0)
}

#[cfg(unix)]
fn set_mode(path: &Path, mode: u32) -> std::io::Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode))
}

#[cfg(not(unix))]
fn set_mode(_path: &Path, _mode: u32) -> std::io::Result<()> {
    Ok(())
}

/// Write a file readable only by the owner.
pub fn write_private(path: &Path, bytes: &[u8]) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("cannot create {}: {e}", parent.display()))?;
    }
    let tmp = path.with_extension("wardline-tmp");
    std::fs::write(&tmp, bytes).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    set_mode(&tmp, 0o600).map_err(|e| format!("cannot chmod {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("cannot write {}: {e}", path.display()))
}

/// Atomically replace a file, keeping the original's permissions.
pub(crate) fn replace_preserving_mode(path: &Path, bytes: &[u8]) -> Result<(), String> {
    let perms = std::fs::metadata(path).map(|m| m.permissions()).ok();
    let tmp = path.with_extension("wardline-tmp");
    std::fs::write(&tmp, bytes).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    if let Some(p) = perms {
        let _ = std::fs::set_permissions(&tmp, p);
    }
    std::fs::rename(&tmp, path).map_err(|e| format!("cannot replace {}: {e}", path.display()))
}

/// `<file>.bak`, or `<file>.<unix-ts>.bak` when a backup already exists (never clobber the
/// pristine original with an already-wrapped copy).
pub(crate) fn backup_path(path: &Path) -> PathBuf {
    let first = PathBuf::from(format!("{}.bak", path.display()));
    if !first.exists() {
        return first;
    }
    PathBuf::from(format!("{}.{}.bak", path.display(), now_secs()))
}

/// Same file or directory, looking through symlinks (macOS `/var` -> `/private/var`, symlinked
/// homes). Falls back to comparing absolute paths when either side does not exist.
pub(crate) fn same_path(a: &Path, b: &Path) -> bool {
    match (std::fs::canonicalize(a), std::fs::canonicalize(b)) {
        (Ok(x), Ok(y)) => x == y,
        _ => absolute(a) == absolute(b),
    }
}

pub(crate) fn absolute(p: &Path) -> PathBuf {
    if p.is_absolute() {
        p.to_path_buf()
    } else {
        std::env::current_dir().map(|c| c.join(p)).unwrap_or_else(|_| p.to_path_buf())
    }
}

struct ConfigPlan {
    detected: DetectedConfig,
    original_text: String,
    new_doc: Option<OJson>,
    servers: Vec<Value>,
    diff: String,
    error: Option<String>,
}

fn key_record(key: &ed25519_dalek::SigningKey) -> Vec<u8> {
    let rec = json!({ "did": did_for_signing_key(key), "secret_hex": signing_key_to_seed_hex(key) });
    let mut bytes = serde_json::to_vec_pretty(&rec).expect("json serialization is infallible");
    bytes.push(b'\n');
    bytes
}

pub fn cmd_init(args: InitArgs) -> Result<CmdOutput, CmdError> {
    let cwd = std::env::current_dir().map_err(|e| format!("cannot read cwd: {e}"))?;
    let home = absolute(&args.home.clone().unwrap_or_else(default_home));
    let config_path = home.join(CONFIG_FILE);
    let explicit_bin = args.wardline_bin.is_some();
    let wardline_bin = match &args.wardline_bin {
        Some(p) => {
            let p = absolute(p);
            if !p.is_file() {
                return Err(format!("--wardline-bin {} does not exist", p.display()).into());
            }
            p
        }
        None => std::env::current_exe().map_err(|e| format!("cannot locate wardline binary: {e}"))?,
    };
    let mut warnings: Vec<String> = Vec::new();
    let build_artifact = is_build_artifact(&wardline_bin);
    if build_artifact {
        warnings.push(format!(
            "{} is a cargo build artifact; rewritten entries will break after `cargo clean`. Install wardline (cargo install or a release binary) and re-run init, or pass --wardline-bin",
            wardline_bin.display()
        ));
    }
    // re-point existing entries only at a stable binary (or one named explicitly)
    let rebind = explicit_bin || !build_artifact;

    // 1. existing or fresh configuration
    let existing = config_path.is_file();
    let mut cfg = if existing {
        WardlineConfig::load(&home)?
    } else {
        let repo = sanitize_id(cwd.file_name().and_then(|n| n.to_str()).unwrap_or("workspace"));
        let mut c: WardlineConfig = toml::from_str("").map_err(|e| e.to_string())?;
        c.policy = default_policy(&repo);
        if let Some(l) = &args.listen {
            c.proxy.listen = l.clone();
        }
        if let Some(l) = &args.spool_listen {
            c.spool.listen = l.clone();
        }
        c
    };
    let mut config_changed = false;
    if let Some(ttl) = args.ttl {
        config_changed |= cfg.identity.ucan_ttl_secs != ttl;
        cfg.identity.ucan_ttl_secs = ttl;
    }
    let allow_tools = parse_allow_tools(&args.allow_tools)?;

    // 2. client configs
    let detected: Vec<DetectedConfig> = if args.config.is_empty() {
        detect(&cwd)
    } else {
        let mut v = Vec::new();
        for p in &args.config {
            let p = absolute(p);
            if !p.is_file() {
                return Err(format!("--config {} does not exist", p.display()).into());
            }
            v.push(classify(&p, &cwd));
        }
        v
    };

    // 3. plan each config
    let mut plans = Vec::new();
    for d in detected {
        let mut plan = ConfigPlan { detected: d.clone(), original_text: String::new(), new_doc: None, servers: vec![], diff: String::new(), error: None };
        let text = match std::fs::read_to_string(&d.path) {
            Ok(t) => t,
            Err(e) => {
                plan.error = Some(format!("unreadable: {e}"));
                plans.push(plan);
                continue;
            }
        };
        let doc: OJson = match serde_json::from_str(&text) {
            Ok(v) => v,
            Err(e) => {
                plan.error = Some(format!("not valid JSON, left untouched: {e}"));
                plan.original_text = text;
                plans.push(plan);
                continue;
            }
        };
        let mut new_doc = doc.clone();
        let mut changed = false;
        for scope in &d.scopes {
            let Some(OJson::Object(entries)) = scope_map(&doc, scope) else { continue };
            for (name, entry) in entries {
                let mut record = json!({ "name": name, "scope": scope.join(".") });
                if is_wrapped(entry) {
                    record["action"] = json!("already_wrapped");
                    let wargs = entry.get("args").and_then(OJson::str_array).unwrap_or_default();
                    if let Some(pos) = wargs.iter().position(|a| a == "--server") {
                        record["server_id"] = json!(wargs.get(pos + 1));
                    }
                    let entry_home = wargs.iter().position(|a| a == "--home").and_then(|i| wargs.get(i + 1)).map(PathBuf::from);
                    let current = entry.get("command").and_then(OJson::as_str).unwrap_or("");
                    let ours = entry_home.map(|h| same_path(&h, &home)).unwrap_or(false);
                    if ours && rebind && Path::new(current) != wardline_bin {
                        let mut updated = entry.clone();
                        updated.set("command", OJson::String(wardline_bin.display().to_string()));
                        if let Some(OJson::Object(target)) = scope_map_mut(&mut new_doc, scope) {
                            if let Some(slot) = target.iter_mut().find(|(k, _)| k == name) {
                                slot.1 = updated;
                            }
                        }
                        changed = true;
                        record["action"] = json!("update_binary");
                        record["reason"] = json!(format!("{current} -> {}", wardline_bin.display()));
                    }
                    plan.servers.push(record);
                    continue;
                }
                if !args.server.is_empty() && !args.server.contains(name) {
                    record["action"] = json!("skipped");
                    record["reason"] = json!("not selected with --server");
                    plan.servers.push(record);
                    continue;
                }
                let ty = entry.get("type").and_then(OJson::as_str).unwrap_or("stdio");
                if entry.get("url").is_some() || matches!(ty, "http" | "sse" | "streamable-http") {
                    record["action"] = json!("skipped");
                    record["reason"] = json!("remote (http/sse) MCP transports are not wrapped yet; only stdio servers");
                    plan.servers.push(record);
                    continue;
                }
                let Some(command) = entry.get("command").and_then(OJson::as_str) else {
                    record["action"] = json!("skipped");
                    record["reason"] = json!("entry has no command");
                    plan.servers.push(record);
                    continue;
                };
                let env: BTreeMap<String, String> = entry
                    .get("env")
                    .and_then(OJson::string_map)
                    .unwrap_or_default()
                    .into_iter()
                    .collect();
                let cwd_for_server = entry
                    .get("cwd")
                    .and_then(OJson::as_str)
                    .map(str::to_string)
                    .or_else(|| {
                        if scope.first().map(String::as_str) == Some("projects") {
                            scope.get(1).cloned()
                        } else {
                            d.project_dir.as_ref().map(|p| p.display().to_string())
                        }
                    });
                let mut server = ServerConfig {
                    command: command.to_string(),
                    args: entry.get("args").and_then(OJson::str_array).unwrap_or_default(),
                    env,
                    cwd: cwd_for_server,
                    tools: vec!["*".into()],
                    source: d.path.display().to_string(),
                    ..Default::default()
                };
                // stable id: reuse an identical definition, otherwise suffix on collision
                let base = sanitize_id(name);
                let same = |a: &ServerConfig, b: &ServerConfig| a.command == b.command && a.args == b.args && a.env == b.env && a.cwd == b.cwd;
                let mut id = base.clone();
                let mut n = 2;
                while let Some(existing) = cfg.servers.get(&id) {
                    if same(existing, &server) {
                        // keep every operator edit (tools, timeouts, guard exceptions)
                        server = existing.clone();
                        break;
                    }
                    id = format!("{base}-{n}");
                    n += 1;
                }
                if let Some(tools) = allow_tools.get(name).or_else(|| allow_tools.get(&id)) {
                    server.tools = tools.clone();
                }
                cfg.servers.insert(id.clone(), server);

                // rewrite the client entry: same key, other fields kept, command routed via wardline
                let mut wrapped = entry.clone();
                wrapped.remove("env");
                wrapped.remove("cwd");
                wrapped.set("command", OJson::String(wardline_bin.display().to_string()));
                wrapped.set(
                    "args",
                    OJson::from_strs(["mcp-stdio".to_string(), "--home".into(), home.display().to_string(), "--server".into(), id.clone()]),
                );
                if let Some(OJson::Object(target)) = scope_map_mut(&mut new_doc, scope) {
                    if let Some(slot) = target.iter_mut().find(|(k, _)| k == name) {
                        slot.1 = wrapped;
                    }
                }
                changed = true;
                record["action"] = json!("wrap");
                record["server_id"] = json!(id);
                plan.servers.push(record);
            }
        }
        if changed {
            let before = redact(&doc, &d.scopes).to_pretty();
            let after = redact(&new_doc, &d.scopes).to_pretty();
            plan.diff = line_diff(&d.path.display().to_string(), &before, &after);
            plan.new_doc = Some(new_doc);
        }
        plan.original_text = text;
        plans.push(plan);
    }

    // --allow-tools also narrows servers wrapped by an earlier init
    for (name, tools) in &allow_tools {
        if let Some(server) = cfg.servers.get_mut(name) {
            if &server.tools != tools {
                server.tools = tools.clone();
                config_changed = true;
            }
        }
    }
    let servers_added = plans.iter().any(|p| p.new_doc.is_some()) || config_changed;

    // 4. identity (kept if present) and agent delegation
    let key_paths = [
        ("root", cfg.resolve(&home, &cfg.identity.root_key)),
        ("agent", cfg.resolve(&home, &cfg.identity.agent_key)),
        ("proxy", cfg.resolve(&home, &cfg.identity.proxy_key)),
    ];
    let mut keys = Vec::new();
    let mut created_keys = Vec::new();
    for (role, path) in &key_paths {
        if path.is_file() {
            keys.push(load_signing_key(&path.display().to_string())?);
        } else {
            keys.push(generate_signing_key());
            created_keys.push(*role);
        }
    }
    let (root_key, agent_key, proxy_key) = (&keys[0], &keys[1], &keys[2]);
    let root_did = did_for_signing_key(root_key);
    let agent_did = did_for_signing_key(agent_key);
    let epoch = current_epoch(&cfg, &home, &root_did);
    let token = mint_agent_ucan(&cfg, root_key, &agent_did, epoch);
    let ucan_path = cfg.resolve(&home, &cfg.identity.agent_ucan);

    let wrapped_ids: Vec<String> = plans
        .iter()
        .flat_map(|p| p.servers.iter())
        .filter(|s| matches!(s["action"].as_str(), Some("wrap" | "already_wrapped" | "update_binary")))
        .filter_map(|s| s["server_id"].as_str().map(str::to_string))
        .collect();

    let configs_json: Vec<Value> = plans
        .iter()
        .map(|p| {
            json!({
                "path": p.detected.path.display().to_string(),
                "client": p.detected.client,
                "changed": p.new_doc.is_some(),
                "error": p.error,
                "servers": p.servers,
                "diff": if args.dry_run && !p.diff.is_empty() { Value::String(p.diff.clone()) } else { Value::Null },
            })
        })
        .collect();

    let mut human = String::new();
    human.push_str(&format!("wardline home: {}\n", home.display()));
    if plans.is_empty() {
        human.push_str("no MCP client configs found (pass --config <path>)\n");
    }
    for p in &plans {
        human.push_str(&format!("\n{} [{}]\n", p.detected.path.display(), p.detected.client));
        if let Some(e) = &p.error {
            human.push_str(&format!("  ! {e}\n"));
        }
        for s in &p.servers {
            let reason = s["reason"].as_str().map(|r| format!(" ({r})")).unwrap_or_default();
            human.push_str(&format!("  {:<16} {}{}\n", s["action"].as_str().unwrap_or(""), s["name"].as_str().unwrap_or(""), reason));
        }
        if !p.diff.is_empty() && args.dry_run {
            human.push('\n');
            human.push_str(&p.diff);
        }
    }

    let interactive = !args.non_interactive && !args.dry_run && std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    if interactive {
        eprint!("{human}\nApply these changes? [y/N] ");
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer).map_err(|e| e.to_string())?;
        if !matches!(answer.trim(), "y" | "Y" | "yes") {
            return Err("aborted: no changes written".to_string().into());
        }
    }

    // 5. write
    let mut backups = BTreeMap::new();
    if !args.dry_run {
        std::fs::create_dir_all(&home).map_err(|e| format!("cannot create {}: {e}", home.display()))?;
        let _ = set_mode(&home, 0o700);
        for ((_, path), key) in key_paths.iter().zip(&keys) {
            if !path.is_file() {
                write_private(path, &key_record(key))?;
            }
        }
        // only (re)write wardline.toml when it is new or gained servers, keeping user edits
        if !existing || servers_added {
            write_private(&config_path, render_config(&cfg).as_bytes())?;
        }
        let mut tok = serde_json::to_vec_pretty(&token).map_err(|e| e.to_string())?;
        tok.push(b'\n');
        write_private(&ucan_path, &tok)?;
        let spool_dir = cfg.resolve(&home, &cfg.spool.dir);
        std::fs::create_dir_all(&spool_dir).map_err(|e| format!("cannot create {}: {e}", spool_dir.display()))?;
        for p in &plans {
            if let Some(doc) = &p.new_doc {
                let bak = backup_path(&p.detected.path);
                std::fs::copy(&p.detected.path, &bak).map_err(|e| format!("cannot back up {}: {e}", p.detected.path.display()))?;
                replace_preserving_mode(&p.detected.path, doc.to_pretty().as_bytes())?;
                backups.insert(p.detected.path.display().to_string(), bak.display().to_string());
            }
        }
    }

    let configs_json: Vec<Value> = configs_json
        .into_iter()
        .map(|mut c| {
            c["backup"] = backups.get(c["path"].as_str().unwrap_or("")).map(|b| json!(b)).unwrap_or(Value::Null);
            c
        })
        .collect();

    let next_steps = vec![
        format!("wardline up --home {}", home.display()),
        format!("wardline doctor --home {}", home.display()),
        "restart your MCP client so it picks up the rewritten config".to_string(),
    ];
    let out = json!({
        "ok": true,
        "dry_run": args.dry_run,
        "home": home.display().to_string(),
        "config_file": config_path.display().to_string(),
        "config_existed": existing,
        "identity": {
            "root_did": root_did,
            "agent_did": agent_did,
            "proxy_did": did_for_signing_key(proxy_key),
            "created_keys": created_keys,
        },
        "agent_ucan": {
            "path": ucan_path.display().to_string(),
            "cid": token.cid(),
            "exp": token.exp,
            "capabilities": token.att,
        },
        "proxy_url": cfg.proxy_url(),
        "configs": configs_json,
        "wrapped_servers": wrapped_ids,
        "wardline_bin": wardline_bin.display().to_string(),
        "warnings": warnings,
        "next_steps": next_steps,
    });

    for w in &warnings {
        human.push_str(&format!("\nwarning: {w}\n"));
    }
    if args.dry_run {
        human.push_str("\ndry run: nothing written\n");
    } else {
        human.push_str(&format!("\nwrote {}\n", config_path.display()));
        for (orig, bak) in &backups {
            human.push_str(&format!("backed up {orig} -> {bak}\n"));
        }
        human.push_str(&format!("agent did: {agent_did}\nroot did:  {root_did}\n"));
    }
    human.push_str("\nnext:\n");
    for s in &next_steps {
        human.push_str(&format!("  {s}\n"));
    }
    Ok(CmdOutput { json: out, human })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ids_are_uri_safe() {
        assert_eq!(sanitize_id("github"), "github");
        assert_eq!(sanitize_id("my server/v2@x"), "my-server-v2-x");
        assert_eq!(sanitize_id(".."), "server");
        assert_eq!(sanitize_id("??"), "server");
    }

    #[test]
    fn diff_is_localized() {
        let a = "a\nb\nc\nd\ne\n";
        let b = "a\nb\nX\nd\ne\n";
        let d = line_diff("f", a, b);
        assert!(d.contains("-c\n+X\n"));
        assert!(d.contains(" b\n") && d.contains(" d\n"));
        assert!(line_diff("f", a, a).is_empty());
    }

    #[test]
    fn build_artifacts() {
        assert!(is_build_artifact(Path::new("/src/wardline/target/debug/wardline")));
        assert!(is_build_artifact(Path::new("/src/wardline/target/x86_64-unknown-linux-gnu/release/wardline")));
        assert!(!is_build_artifact(Path::new("/home/u/.cargo/bin/wardline")));
        assert!(!is_build_artifact(Path::new("/usr/local/bin/wardline")));
    }

    #[test]
    fn wrapped_detection() {
        let e: OJson = serde_json::from_str(r#"{"command":"/usr/bin/wardline","args":["mcp-stdio","--server","x"]}"#).unwrap();
        assert!(is_wrapped(&e));
        let e: OJson = serde_json::from_str(r#"{"command":"npx","args":["-y","pkg"]}"#).unwrap();
        assert!(!is_wrapped(&e));
    }
}

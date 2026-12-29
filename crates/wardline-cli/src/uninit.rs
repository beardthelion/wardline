//! `wardline uninit`: put wrapped MCP client entries back the way they were before `init`.
//!
//! The original command, args, env and cwd come from `wardline.toml`, so entries are restored in
//! place and any other edits made to the client config since `init` are kept (unlike copying a
//! `.bak` file back). Keys, policy and `wardline.toml` are left alone, so a later `wardline init`
//! re-wraps with the same server ids.

use std::collections::BTreeMap;
use std::io::IsTerminal;
use std::path::{Path, PathBuf};

use serde_json::{json, Value};

use crate::config::{default_home, ServerConfig, WardlineConfig, CONFIG_FILE};
use crate::init::{
    absolute, backup_path, classify, detect, is_wrapped, line_diff, redact, replace_preserving_mode, same_path,
    scope_map, scope_map_mut, DetectedConfig,
};
use crate::ojson::OJson;
use crate::{CmdError, CmdOutput};

#[derive(clap::Args, Debug)]
pub struct UninitArgs {
    /// MCP client config to restore (repeatable). Default: auto-detected configs plus every
    /// config recorded as a `source` in wardline.toml
    #[arg(long)]
    pub config: Vec<PathBuf>,
    /// wardline home directory (default: $WARDLINE_HOME or ~/.wardline)
    #[arg(long)]
    pub home: Option<PathBuf>,
    /// Only restore these servers, by client entry name or wardline server id (repeatable)
    #[arg(long)]
    pub server: Vec<String>,
    /// Never prompt
    #[arg(long)]
    pub non_interactive: bool,
    /// Print the plan and diffs without writing anything
    #[arg(long)]
    pub dry_run: bool,
}

/// Every `mcpServers` map in the file. Claude Code keeps one per project in `~/.claude.json`,
/// and `init` may have wrapped entries in projects other than the current directory.
fn all_scopes(d: &DetectedConfig, doc: &OJson) -> Vec<Vec<String>> {
    let mut scopes = vec![vec!["mcpServers".to_string()]];
    if d.client == "claude-code" {
        if let Some(OJson::Object(projects)) = doc.get("projects") {
            for (dir, _) in projects {
                scopes.push(vec!["projects".into(), dir.clone(), "mcpServers".into()]);
            }
        }
    }
    for s in &d.scopes {
        if !scopes.contains(s) {
            scopes.push(s.clone());
        }
    }
    scopes
}

fn flag_value(args: &[String], flag: &str) -> Option<String> {
    args.iter().position(|a| a == flag).and_then(|i| args.get(i + 1).cloned())
}

/// The cwd `init` would have derived for an entry in this scope; such a cwd was never written
/// to the client config, so it is not restored either.
fn implied_cwd(d: &DetectedConfig, scope: &[String]) -> Option<String> {
    if scope.first().map(String::as_str) == Some("projects") {
        scope.get(1).cloned()
    } else {
        d.project_dir.as_ref().map(|p| p.display().to_string())
    }
}

/// The client entry for a server: the wrapped entry's other fields (type, disabled, ...) are kept.
pub fn restore_entry(wrapped: &OJson, server: &ServerConfig, implied_cwd: Option<&str>) -> OJson {
    let mut entry = wrapped.clone();
    entry.set("command", OJson::String(server.command.clone()));
    entry.set("args", OJson::from_strs(server.args.iter().cloned()));
    if !server.env.is_empty() {
        let env = server.env.iter().map(|(k, v)| (k.clone(), OJson::String(v.clone()))).collect();
        entry.set("env", OJson::Object(env));
    }
    if let Some(cwd) = &server.cwd {
        if !implied_cwd.is_some_and(|i| same_path(Path::new(i), Path::new(cwd))) {
            entry.set("cwd", OJson::String(cwd.clone()));
        }
    }
    entry
}

pub fn cmd_uninit(args: UninitArgs) -> Result<CmdOutput, CmdError> {
    let cwd = std::env::current_dir().map_err(|e| format!("cannot read cwd: {e}"))?;
    let home = absolute(&args.home.clone().unwrap_or_else(default_home));
    let cfg = WardlineConfig::load(&home)?;

    let detected: Vec<DetectedConfig> = if args.config.is_empty() {
        let mut v = detect(&cwd);
        let mut sources: Vec<PathBuf> = cfg.servers.values().filter(|s| !s.source.is_empty()).map(|s| PathBuf::from(&s.source)).collect();
        sources.sort();
        sources.dedup();
        for p in sources {
            if p.is_file() && !v.iter().any(|d| same_path(&d.path, &p)) {
                v.push(classify(&p, &cwd));
            }
        }
        v
    } else {
        let mut v: Vec<DetectedConfig> = Vec::new();
        for p in &args.config {
            let p = absolute(p);
            if !p.is_file() {
                return Err(format!("--config {} does not exist", p.display()).into());
            }
            if !v.iter().any(|d| same_path(&d.path, &p)) {
                v.push(classify(&p, &cwd));
            }
        }
        v
    };

    struct Plan {
        path: PathBuf,
        client: &'static str,
        new_doc: Option<OJson>,
        servers: Vec<Value>,
        diff: String,
        error: Option<String>,
    }
    let mut plans = Vec::new();
    for d in &detected {
        let mut plan = Plan { path: d.path.clone(), client: d.client, new_doc: None, servers: vec![], diff: String::new(), error: None };
        let doc: OJson = match std::fs::read_to_string(&d.path).map_err(|e| e.to_string()).and_then(|t| serde_json::from_str(&t).map_err(|e| e.to_string())) {
            Ok(doc) => doc,
            Err(e) => {
                plan.error = Some(format!("left untouched: {e}"));
                plans.push(plan);
                continue;
            }
        };
        let scopes = all_scopes(d, &doc);
        let mut new_doc = doc.clone();
        let mut changed = false;
        for scope in &scopes {
            let Some(OJson::Object(entries)) = scope_map(&doc, scope) else { continue };
            for (name, entry) in entries {
                if !is_wrapped(entry) {
                    continue;
                }
                let wargs = entry.get("args").and_then(OJson::str_array).unwrap_or_default();
                // only entries that belong to this home
                let entry_home = flag_value(&wargs, "--home").map(PathBuf::from).unwrap_or_else(default_home);
                if !same_path(&entry_home, &home) {
                    continue;
                }
                let id = flag_value(&wargs, "--server").unwrap_or_default();
                let mut record = json!({ "name": name, "scope": scope.join("."), "server_id": id });
                if !args.server.is_empty() && !args.server.iter().any(|s| s == name || *s == id) {
                    record["action"] = json!("skipped");
                    record["reason"] = json!("not selected with --server");
                    plan.servers.push(record);
                    continue;
                }
                let Some(server) = cfg.servers.get(&id) else {
                    record["action"] = json!("skipped");
                    record["reason"] = json!(format!("server '{id}' is not in {CONFIG_FILE}; restore this entry from a .bak file"));
                    plan.servers.push(record);
                    continue;
                };
                let restored = restore_entry(entry, server, implied_cwd(d, scope).as_deref());
                if let Some(OJson::Object(target)) = scope_map_mut(&mut new_doc, scope) {
                    if let Some(slot) = target.iter_mut().find(|(k, _)| k == name) {
                        slot.1 = restored;
                    }
                }
                changed = true;
                record["action"] = json!("restore");
                plan.servers.push(record);
            }
        }
        if changed {
            plan.diff = line_diff(&d.path.display().to_string(), &redact(&doc, &scopes).to_pretty(), &redact(&new_doc, &scopes).to_pretty());
            plan.new_doc = Some(new_doc);
        }
        plans.push(plan);
    }

    let mut human = format!("wardline home: {}\n", home.display());
    let restore_count = plans.iter().flat_map(|p| &p.servers).filter(|s| s["action"] == "restore").count();
    for p in &plans {
        if p.servers.is_empty() && p.error.is_none() {
            continue;
        }
        human.push_str(&format!("\n{} [{}]\n", p.path.display(), p.client));
        if let Some(e) = &p.error {
            human.push_str(&format!("  ! {e}\n"));
        }
        for s in &p.servers {
            let reason = s["reason"].as_str().map(|r| format!(" ({r})")).unwrap_or_default();
            human.push_str(&format!("  {:<16} {}{}\n", s["action"].as_str().unwrap_or(""), s["name"].as_str().unwrap_or(""), reason));
        }
        if args.dry_run && !p.diff.is_empty() {
            human.push('\n');
            human.push_str(&p.diff);
        }
    }
    if restore_count == 0 {
        human.push_str("\nno wrapped entries found for this home\n");
    }

    let interactive = restore_count > 0 && !args.non_interactive && !args.dry_run && std::io::stdin().is_terminal() && std::io::stdout().is_terminal();
    if interactive {
        eprint!("{human}\nRestore these entries? [y/N] ");
        let mut answer = String::new();
        std::io::stdin().read_line(&mut answer).map_err(|e| e.to_string())?;
        if !matches!(answer.trim(), "y" | "Y" | "yes") {
            return Err("aborted: no changes written".to_string().into());
        }
    }

    let mut backups = BTreeMap::new();
    if !args.dry_run {
        for p in &plans {
            if let Some(doc) = &p.new_doc {
                let bak = backup_path(&p.path);
                std::fs::copy(&p.path, &bak).map_err(|e| format!("cannot back up {}: {e}", p.path.display()))?;
                replace_preserving_mode(&p.path, doc.to_pretty().as_bytes())?;
                backups.insert(p.path.display().to_string(), bak.display().to_string());
            }
        }
    }

    let configs: Vec<Value> = plans
        .iter()
        .map(|p| {
            let path = p.path.display().to_string();
            json!({
                "path": path,
                "client": p.client,
                "changed": p.new_doc.is_some(),
                "error": p.error,
                "servers": p.servers,
                "backup": backups.get(&path),
                "diff": if args.dry_run && !p.diff.is_empty() { Value::String(p.diff.clone()) } else { Value::Null },
            })
        })
        .collect();

    if args.dry_run {
        human.push_str("\ndry run: nothing written\n");
    } else {
        for (orig, bak) in &backups {
            human.push_str(&format!("\nrestored {orig} (previous version saved to {bak})"));
        }
        if !backups.is_empty() {
            human.push_str(&format!(
                "\n\n{} and your keys are kept; `wardline init` re-wraps with the same server ids.\nrestart your MCP client so it picks up the restored config\n",
                home.join(CONFIG_FILE).display()
            ));
        }
    }

    let out = json!({
        "ok": true,
        "dry_run": args.dry_run,
        "home": home.display().to_string(),
        "restored": restore_count,
        "configs": configs,
    });
    Ok(CmdOutput { json: out, human })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn restore_keeps_other_fields_and_skips_implied_cwd() {
        let wrapped: OJson = serde_json::from_str(
            r#"{"type":"stdio","command":"/usr/bin/wardline","args":["mcp-stdio","--home","/h","--server","gh"],"disabled":false}"#,
        )
        .unwrap();
        let mut env = BTreeMap::new();
        env.insert("TOKEN".to_string(), "${GH_TOKEN}".to_string());
        let server = ServerConfig {
            command: "npx".into(),
            args: vec!["-y".into(), "gh-mcp".into()],
            env,
            cwd: Some("/proj".into()),
            ..Default::default()
        };
        let restored = restore_entry(&wrapped, &server, Some("/proj"));
        assert_eq!(
            restored.to_pretty(),
            OJson::Object(vec![
                ("type".into(), OJson::String("stdio".into())),
                ("command".into(), OJson::String("npx".into())),
                ("args".into(), OJson::from_strs(["-y", "gh-mcp"])),
                ("disabled".into(), OJson::Bool(false)),
                ("env".into(), OJson::Object(vec![("TOKEN".into(), OJson::String("${GH_TOKEN}".into()))])),
            ])
            .to_pretty()
        );
        let restored = restore_entry(&wrapped, &server, None);
        assert_eq!(restored.get("cwd").and_then(OJson::as_str), Some("/proj"));
    }

    /// macOS: `/var` is a symlink to `/private/var`, so the detected path and the `source`
    /// recorded at init can name the same file differently.
    #[cfg(unix)]
    #[test]
    fn symlinked_paths_are_the_same_config() {
        let root = std::env::temp_dir().join(format!("wardline-uninit-link-{}", std::process::id()));
        let real = root.join("real");
        std::fs::create_dir_all(&real).unwrap();
        let link = root.join("link");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&real, &link).unwrap();
        std::fs::write(real.join("mcp.json"), "{}").unwrap();
        assert!(same_path(&real.join("mcp.json"), &link.join("mcp.json")));
        assert!(same_path(&real, &link));
        assert!(!same_path(&real, &root));

        // the implied cwd spelled through the symlink is still implied
        let wrapped: OJson = serde_json::from_str(r#"{"command":"wardline","args":["mcp-stdio"]}"#).unwrap();
        let server = ServerConfig { command: "x".into(), cwd: Some(link.display().to_string()), ..Default::default() };
        let restored = restore_entry(&wrapped, &server, Some(&real.display().to_string()));
        assert!(restored.get("cwd").is_none());
        let _ = std::fs::remove_dir_all(&root);
    }
}

//! `wardline.toml`: local identity, gateway, policy and control-plane configuration.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use wardline_core::attenuation::Capability;
use wardline_proxy::ssrf::ArgHost;
use wardline_proxy::upstream::{StdioLimits, StdioServerConfig, MAX_CONCURRENCY, MAX_TIMEOUT_SECS};
use wardline_proxy::ArgGuardPolicy;

pub const CONFIG_FILE: &str = "wardline.toml";
pub const DEFAULT_PROXY_LISTEN: &str = "127.0.0.1:8787";
pub const DEFAULT_SPOOL_LISTEN: &str = "127.0.0.1:7745";
pub const DEFAULT_UCAN_TTL_SECS: u64 = 30 * 24 * 3600;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WardlineConfig {
    #[serde(default = "one")]
    pub version: u32,
    #[serde(default)]
    pub identity: IdentityConfig,
    #[serde(default)]
    pub proxy: ProxyConfig,
    #[serde(default)]
    pub spool: SpoolConfig,
    #[serde(default)]
    pub egress: EgressConfig,
    #[serde(default)]
    pub control_plane: ControlPlaneConfig,
    #[serde(default)]
    pub policy: PolicyConfig,
    #[serde(default)]
    pub servers: BTreeMap<String, ServerConfig>,
}

fn one() -> u32 {
    1
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct IdentityConfig {
    pub root_key: String,
    pub agent_key: String,
    pub proxy_key: String,
    pub agent_ucan: String,
    pub ucan_ttl_secs: u64,
}

impl Default for IdentityConfig {
    fn default() -> Self {
        Self {
            root_key: "keys/root.key".into(),
            agent_key: "keys/agent.key".into(),
            proxy_key: "keys/proxy.key".into(),
            agent_ucan: "agent.ucan.json".into(),
            ucan_ttl_secs: DEFAULT_UCAN_TTL_SECS,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ProxyConfig {
    pub listen: String,
    pub max_resp_kb: u64,
    pub crl_file: String,
}

impl Default for ProxyConfig {
    fn default() -> Self {
        Self { listen: DEFAULT_PROXY_LISTEN.into(), max_resp_kb: 256, crl_file: "crl.json".into() }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpoolConfig {
    pub listen: String,
    pub dir: String,
    #[serde(default)]
    pub bundler_url: String,
}

impl Default for SpoolConfig {
    fn default() -> Self {
        Self { listen: DEFAULT_SPOOL_LISTEN.into(), dir: "spool".into(), bundler_url: String::new() }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EgressConfig {
    /// Scan MCP tool-call arguments for URLs that resolve to non-public addresses.
    pub inspect_tool_args: bool,
}

impl Default for EgressConfig {
    fn default() -> Self {
        Self { inspect_tool_args: true }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ControlPlaneConfig {
    /// Signed CRL feed URL. Empty = local-only.
    #[serde(default)]
    pub crl_sync_url: String,
    /// Remote policy endpoint. Empty = local-only (reserved for a hosted control plane).
    #[serde(default)]
    pub policy_url: String,
    /// Environment variable holding the control-plane bearer token.
    #[serde(default = "default_api_key_env")]
    pub api_key_env: String,
    #[serde(default = "default_sync_interval")]
    pub sync_interval_secs: u64,
}

fn default_api_key_env() -> String {
    "WARDLINE_CONTROL_PLANE_TOKEN".into()
}

fn default_sync_interval() -> u64 {
    30
}

impl Default for ControlPlaneConfig {
    fn default() -> Self {
        Self {
            crl_sync_url: String::new(),
            policy_url: String::new(),
            api_key_env: default_api_key_env(),
            sync_interval_secs: default_sync_interval(),
        }
    }
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PolicyConfig {
    #[serde(default)]
    pub capabilities: Vec<PolicyCapability>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct PolicyCapability {
    pub with: String,
    pub can: String,
    #[serde(default)]
    pub nb: BTreeMap<String, toml::Value>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct ServerConfig {
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cwd: Option<String>,
    /// Tool allowlist. `["*"]` grants every tool the server exposes.
    #[serde(default = "all_tools")]
    pub tools: Vec<String>,
    /// Client config this entry was imported from (informational; used by `wardline uninit`).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source: String,
    /// Per-call timeout in seconds (default 60, max 3600).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub timeout_secs: Option<u64>,
    /// Server processes run in parallel (default 1, max 16). Calls beyond this queue.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_concurrency: Option<usize>,
    /// Override `[egress] inspect_tool_args` for this server.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub inspect_tool_args: Option<bool>,
    /// Non-public hosts this server's tool arguments may reference, e.g. ["localhost:3000"].
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_arg_hosts: Vec<String>,
}

fn all_tools() -> Vec<String> {
    vec!["*".into()]
}

impl ServerConfig {
    pub fn stdio_config(&self) -> StdioServerConfig {
        StdioServerConfig {
            command: self.command.clone(),
            args: self.args.clone(),
            env: self.env.clone(),
            cwd: self.cwd.as_ref().map(PathBuf::from),
        }
    }

    pub fn stdio_limits(&self) -> StdioLimits {
        let d = StdioLimits::default();
        StdioLimits {
            timeout: self.timeout_secs.map(Duration::from_secs).unwrap_or(d.timeout),
            max_concurrency: self.max_concurrency.unwrap_or(d.max_concurrency),
        }
    }

    /// Check the per-server settings, returning a human-readable problem.
    pub fn validate(&self) -> Result<(), String> {
        if let Some(t) = self.timeout_secs {
            if t == 0 || t > MAX_TIMEOUT_SECS {
                return Err(format!("timeout_secs = {t} must be between 1 and {MAX_TIMEOUT_SECS}"));
            }
        }
        if let Some(n) = self.max_concurrency {
            if n == 0 || n > MAX_CONCURRENCY {
                return Err(format!("max_concurrency = {n} must be between 1 and {MAX_CONCURRENCY}"));
            }
        }
        self.arg_hosts().map(|_| ())
    }

    pub fn arg_hosts(&self) -> Result<Vec<ArgHost>, String> {
        self.allow_arg_hosts
            .iter()
            .map(|h| ArgHost::parse(h).map_err(|e| format!("allow_arg_hosts: {e}")))
            .collect()
    }

    /// The tool-argument guard for this server, or `None` when it just follows the global switch.
    pub fn arg_policy(&self, global: bool) -> Result<Option<ArgGuardPolicy>, String> {
        if self.inspect_tool_args.is_none() && self.allow_arg_hosts.is_empty() {
            return Ok(None);
        }
        Ok(Some(ArgGuardPolicy {
            enabled: self.inspect_tool_args.unwrap_or(global),
            allow_hosts: self.arg_hosts()?,
        }))
    }
}

fn toml_to_json(v: &toml::Value) -> Value {
    match v {
        toml::Value::String(s) => Value::String(s.clone()),
        toml::Value::Integer(i) => Value::from(*i),
        toml::Value::Float(f) => serde_json::Number::from_f64(*f).map(Value::Number).unwrap_or(Value::Null),
        toml::Value::Boolean(b) => Value::Bool(*b),
        toml::Value::Datetime(d) => Value::String(d.to_string()),
        toml::Value::Array(a) => Value::Array(a.iter().map(toml_to_json).collect()),
        toml::Value::Table(t) => Value::Object(t.iter().map(|(k, v)| (k.clone(), toml_to_json(v))).collect()),
    }
}

impl WardlineConfig {
    pub fn load(home: &Path) -> Result<Self, String> {
        let path = home.join(CONFIG_FILE);
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("cannot read {}: {e} (run `wardline init` first)", path.display()))?;
        toml::from_str(&text).map_err(|e| format!("invalid {}: {e}", path.display()))
    }

    pub fn resolve(&self, home: &Path, rel: &str) -> PathBuf {
        let p = Path::new(rel);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            home.join(p)
        }
    }

    pub fn proxy_url(&self) -> String {
        format!("http://{}", self.proxy.listen)
    }

    /// The capabilities the agent UCAN carries: the explicit policy capabilities plus one
    /// `mcp://<server>/` grant per wrapped server, narrowed by its tool allowlist.
    pub fn agent_capabilities(&self) -> Vec<Capability> {
        let mut caps: Vec<Capability> = self
            .policy
            .capabilities
            .iter()
            .map(|c| Capability {
                with: c.with.clone(),
                can: c.can.clone(),
                nb: c.nb.iter().map(|(k, v)| (k.clone(), toml_to_json(v))).collect(),
            })
            .collect();
        for (id, server) in &self.servers {
            let mut nb = BTreeMap::new();
            if !server.tools.iter().any(|t| t == "*") {
                nb.insert("tool_names".to_string(), Value::from(server.tools.clone()));
            }
            caps.push(Capability { with: format!("mcp://{id}/"), can: "mcp/*".into(), nb });
        }
        caps
    }
}

/// `$WARDLINE_HOME`, else `~/.wardline`.
pub fn default_home() -> PathBuf {
    if let Ok(h) = std::env::var("WARDLINE_HOME") {
        if !h.is_empty() {
            return PathBuf::from(h);
        }
    }
    home_dir().join(".wardline")
}

pub fn home_dir() -> PathBuf {
    std::env::var_os("HOME")
        .or_else(|| std::env::var_os("USERPROFILE"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from("."))
}

fn toml_str(s: &str) -> String {
    toml::Value::String(s.to_string()).to_string()
}

fn toml_inline<T: Serialize>(v: &T) -> String {
    let value = toml::Value::try_from(v).expect("toml-serializable value");
    value.to_string()
}

/// Render a commented `wardline.toml`. Hand-rendered so the defaults are self-documenting.
pub fn render_config(cfg: &WardlineConfig) -> String {
    let mut out = String::new();
    out.push_str("# wardline.toml: generated by `wardline init`. Edit freely, then restart `wardline up`.\n");
    out.push_str("# Policy changes take effect on the next `wardline up`: the agent UCAN is re-minted from this file.\n");
    out.push_str(&format!("version = {}\n\n", cfg.version));

    out.push_str("[identity]\n# Paths are relative to this file. Keys are Ed25519 seeds (hex), mode 0600.\n");
    out.push_str(&format!("root_key = {}     # root operator: signs delegations, revocations, epochs\n", toml_str(&cfg.identity.root_key)));
    out.push_str(&format!("agent_key = {}   # agent subkey: signs per-call proof-of-possession\n", toml_str(&cfg.identity.agent_key)));
    out.push_str(&format!("proxy_key = {}   # gateway: signs provenance receipts\n", toml_str(&cfg.identity.proxy_key)));
    out.push_str(&format!("agent_ucan = {}\n", toml_str(&cfg.identity.agent_ucan)));
    out.push_str(&format!("ucan_ttl_secs = {}\n\n", cfg.identity.ucan_ttl_secs));

    out.push_str("[proxy]\n# Loopback only by default. Do not expose the gateway on a public interface.\n");
    out.push_str(&format!("listen = {}\n", toml_str(&cfg.proxy.listen)));
    out.push_str(&format!("max_resp_kb = {}\n", cfg.proxy.max_resp_kb));
    out.push_str(&format!("crl_file = {}     # persisted revocations + epoch watermarks\n\n", toml_str(&cfg.proxy.crl_file)));

    out.push_str("[spool]\n");
    out.push_str(&format!("listen = {}\n", toml_str(&cfg.spool.listen)));
    out.push_str(&format!("dir = {}\n", toml_str(&cfg.spool.dir)));
    out.push_str("# Arweave ANS-104 bundler endpoint. Empty = dry-run (items written next to the CAR files).\n");
    out.push_str(&format!("bundler_url = {}\n\n", toml_str(&cfg.spool.bundler_url)));

    out.push_str("[egress]\n");
    out.push_str("# net:// egress ALWAYS blocks loopback, RFC1918, link-local/metadata (169.254.0.0/16),\n");
    out.push_str("# CGNAT, multicast and unspecified addresses, pins the resolved socket, and refuses redirects.\n");
    out.push_str("# This switch additionally scans MCP tool-call arguments for URLs pointing at those ranges.\n");
    out.push_str(&format!("inspect_tool_args = {}\n\n", cfg.egress.inspect_tool_args));

    out.push_str("[control_plane]\n");
    out.push_str("# Local-only by default. Set crl_sync_url to poll a signed CRL feed from a hosted control plane;\n");
    out.push_str("# while it is unreachable, delegations with TTL > 120s fail closed.\n");
    out.push_str(&format!("crl_sync_url = {}\n", toml_str(&cfg.control_plane.crl_sync_url)));
    out.push_str("# Reserved for remote policy distribution; not applied by the OSS gateway.\n");
    out.push_str(&format!("policy_url = {}\n", toml_str(&cfg.control_plane.policy_url)));
    out.push_str(&format!("api_key_env = {}\n", toml_str(&cfg.control_plane.api_key_env)));
    out.push_str(&format!("sync_interval_secs = {}\n\n", cfg.control_plane.sync_interval_secs));

    out.push_str("# Capabilities granted to the agent in addition to the wrapped MCP servers below.\n");
    out.push_str("# Every capability is attenuable only downward: sub-delegations can narrow, never widen.\n");
    for cap in &cfg.policy.capabilities {
        out.push_str("[[policy.capabilities]]\n");
        out.push_str(&format!("with = {}\n", toml_str(&cap.with)));
        out.push_str(&format!("can = {}\n", toml_str(&cap.can)));
        if !cap.nb.is_empty() {
            out.push_str(&format!("nb = {}\n", toml_inline(&cap.nb)));
        }
        out.push('\n');
    }
    out.push_str("# Example: allow GET egress to one public API, private ranges blocked.\n");
    out.push_str("# [[policy.capabilities]]\n# with = \"net://https/api.github.com/\"\n# can = \"net/get\"\n");
    out.push_str("# nb = { block_private_ip = true, max_resp_kb = 512 }\n\n");

    out.push_str("# Wrapped MCP servers. The proxy spawns these; your MCP client talks to `wardline mcp-stdio`.\n");
    out.push_str("# Narrow `tools` to an explicit list (e.g. [\"search\", \"read_file\"]) for least privilege.\n");
    out.push_str("# Optional per server: timeout_secs = 300, max_concurrency = 2,\n");
    out.push_str("# allow_arg_hosts = [\"localhost:3000\"] (exact hosts its tool arguments may point at),\n");
    out.push_str("# inspect_tool_args = false (turn the argument guard off for this server only).\n");
    for (id, s) in &cfg.servers {
        out.push_str(&format!("[servers.{}]\n", toml_key(id)));
        out.push_str(&format!("command = {}\n", toml_str(&s.command)));
        out.push_str(&format!("args = {}\n", toml_inline(&s.args)));
        if !s.env.is_empty() {
            out.push_str(&format!("env = {}\n", toml_inline(&s.env)));
        }
        if let Some(cwd) = &s.cwd {
            out.push_str(&format!("cwd = {}\n", toml_str(cwd)));
        }
        out.push_str(&format!("tools = {}\n", toml_inline(&s.tools)));
        if let Some(t) = s.timeout_secs {
            out.push_str(&format!("timeout_secs = {t}\n"));
        }
        if let Some(n) = s.max_concurrency {
            out.push_str(&format!("max_concurrency = {n}\n"));
        }
        if let Some(b) = s.inspect_tool_args {
            out.push_str(&format!("inspect_tool_args = {b}\n"));
        }
        if !s.allow_arg_hosts.is_empty() {
            out.push_str(&format!("allow_arg_hosts = {}\n", toml_inline(&s.allow_arg_hosts)));
        }
        if !s.source.is_empty() {
            out.push_str(&format!("source = {}\n", toml_str(&s.source)));
        }
        out.push('\n');
    }
    out
}

fn toml_key(k: &str) -> String {
    if !k.is_empty() && k.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_') {
        k.to_string()
    } else {
        toml_str(k)
    }
}

/// Least-privilege default policy for a project: read-only workspace access with secrets denied.
pub fn default_policy(repo: &str) -> PolicyConfig {
    let mut nb = BTreeMap::new();
    nb.insert(
        "deny_glob".to_string(),
        toml::Value::Array(
            ["**/.env*", "**/secrets/**", "**/*.pem", "**/*.key", "**/id_rsa*", "**/.ssh/**", "**/.aws/**"]
                .iter()
                .map(|s| toml::Value::String(s.to_string()))
                .collect(),
        ),
    );
    nb.insert("max_bytes".to_string(), toml::Value::Integer(1_048_576));
    PolicyConfig {
        capabilities: vec![PolicyCapability { with: format!("fs://workspace/{repo}/"), can: "fs/read".into(), nb }],
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn render_roundtrips() {
        let mut cfg = WardlineConfig {
            version: 1,
            identity: Default::default(),
            proxy: Default::default(),
            spool: Default::default(),
            egress: Default::default(),
            control_plane: Default::default(),
            policy: default_policy("demo"),
            servers: BTreeMap::new(),
        };
        let mut env = BTreeMap::new();
        env.insert("TOKEN".into(), "s3cr\"et".into());
        cfg.servers.insert(
            "git hub".into(),
            ServerConfig { command: "npx".into(), args: vec!["-y".into(), "x".into()], env, tools: vec!["a".into()], ..Default::default() },
        );
        let text = render_config(&cfg);
        let back: WardlineConfig = toml::from_str(&text).unwrap();
        assert_eq!(back.servers, cfg.servers);
        assert_eq!(back.policy.capabilities, cfg.policy.capabilities);
        let caps = back.agent_capabilities();
        assert_eq!(caps.len(), 2);
        assert_eq!(caps[1].with, "mcp://git hub/");
        assert_eq!(caps[1].nb["tool_names"], serde_json::json!(["a"]));
        assert_eq!(caps[0].nb["max_bytes"], serde_json::json!(1_048_576));
    }
}

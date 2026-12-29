//! MCP upstream transports for the `/mcp` gateway.
//!
//! * `Http` — a JSON-RPC-over-HTTP endpoint reached through the SSRF-pinned client.
//! * `Stdio` — a local MCP server process (the common case for Claude Code, Claude Desktop and
//!   Cursor configs). The proxy owns the child process: the client never holds the real command,
//!   so every call has to pass through the enforcement pipeline.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use thiserror::Error;
use tokio::io::{AsyncBufReadExt, AsyncReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, ChildStdout, Command};
use tokio::sync::{Mutex, Semaphore, SemaphorePermit};

/// MCP protocol revision the proxy speaks to stdio upstreams.
pub const MCP_PROTOCOL_VERSION: &str = "2025-06-18";

#[derive(Debug, Error)]
pub enum UpstreamError {
    #[error("failed to spawn upstream '{command}': {reason}")]
    Spawn { command: String, reason: String },
    #[error("upstream i/o error: {0}")]
    Io(String),
    #[error("upstream timed out after {0}s")]
    Timeout(u64),
    #[error("upstream response exceeded {0} bytes")]
    TooLarge(u64),
    #[error("upstream protocol error: {0}")]
    Protocol(String),
}

/// Operator-pinned description of a stdio MCP server.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct StdioServerConfig {
    pub command: String,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    #[serde(default)]
    pub cwd: Option<PathBuf>,
}

/// Expand `${VAR}` and `${VAR:-default}` references (the syntax Claude Code supports in
/// `.mcp.json`) against the proxy's environment. Unknown variables expand to the empty string.
pub fn expand_env_refs(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut rest = input;
    while let Some(start) = rest.find("${") {
        out.push_str(&rest[..start]);
        let after = &rest[start + 2..];
        match after.find('}') {
            Some(end) => {
                let inner = &after[..end];
                let (name, default) = match inner.split_once(":-") {
                    Some((n, d)) => (n, Some(d)),
                    None => (inner, None),
                };
                let value = std::env::var(name).ok().filter(|v| !v.is_empty());
                out.push_str(&value.unwrap_or_else(|| default.unwrap_or("").to_string()));
                rest = &after[end + 1..];
            }
            None => {
                out.push_str(&rest[start..]);
                rest = "";
            }
        }
    }
    out.push_str(rest);
    out
}

struct StdioChild {
    // held so the process is killed when the session is dropped (kill_on_drop)
    _child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    next_id: u64,
}

/// Per-server limits for a stdio upstream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StdioLimits {
    /// wall-clock budget for one call (including a cold spawn + initialize)
    pub timeout: Duration,
    /// processes run in parallel for this server; calls beyond this queue
    pub max_concurrency: usize,
}

impl Default for StdioLimits {
    fn default() -> Self {
        Self { timeout: Duration::from_secs(DEFAULT_TIMEOUT_SECS), max_concurrency: 1 }
    }
}

pub const DEFAULT_TIMEOUT_SECS: u64 = 60;
pub const MAX_TIMEOUT_SECS: u64 = 3600;
pub const MAX_CONCURRENCY: usize = 16;

/// Lazily-spawned connections to a stdio MCP server. Each process handles one request at a time;
/// with `max_concurrency > 1` the proxy runs a small pool of independent processes (so a server
/// that keeps per-process state sees calls spread across instances). If a child dies, times out,
/// or desynchronizes, it is killed and respawned on its next call.
pub struct StdioUpstream {
    pub config: StdioServerConfig,
    pub timeout: Duration,
    slots: Vec<Mutex<Option<StdioChild>>>,
    permits: Semaphore,
}

impl StdioUpstream {
    pub fn new(config: StdioServerConfig) -> Self {
        Self::with_limits(config, StdioLimits::default())
    }

    pub fn with_limits(config: StdioServerConfig, limits: StdioLimits) -> Self {
        let n = limits.max_concurrency.clamp(1, MAX_CONCURRENCY);
        let timeout = limits.timeout.clamp(Duration::from_secs(1), Duration::from_secs(MAX_TIMEOUT_SECS));
        Self {
            config,
            timeout,
            slots: (0..n).map(|_| Mutex::new(None)).collect(),
            permits: Semaphore::new(n),
        }
    }

    pub fn max_concurrency(&self) -> usize {
        self.slots.len()
    }

    async fn spawn(&self, max_bytes: u64) -> Result<StdioChild, UpstreamError> {
        let command = expand_env_refs(&self.config.command);
        let mut cmd = Command::new(&command);
        cmd.args(self.config.args.iter().map(|a| expand_env_refs(a)))
            .envs(self.config.env.iter().map(|(k, v)| (k.clone(), expand_env_refs(v))))
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .kill_on_drop(true);
        if let Some(cwd) = &self.config.cwd {
            cmd.current_dir(cwd);
        }
        let mut child = cmd
            .spawn()
            .map_err(|e| UpstreamError::Spawn { command: command.clone(), reason: e.to_string() })?;
        let stdin = child.stdin.take().ok_or_else(|| UpstreamError::Io("no child stdin".into()))?;
        let stdout = child.stdout.take().ok_or_else(|| UpstreamError::Io("no child stdout".into()))?;
        let mut session = StdioChild { _child: child, stdin, stdout: BufReader::new(stdout), next_id: 1 };

        // MCP lifecycle: initialize -> response -> notifications/initialized
        let init = json!({
            "jsonrpc": "2.0",
            "method": "initialize",
            "params": {
                "protocolVersion": MCP_PROTOCOL_VERSION,
                "capabilities": {},
                "clientInfo": { "name": "wardline-proxy", "version": env!("CARGO_PKG_VERSION") },
            },
        });
        let resp = session.request(init, max_bytes).await?;
        if resp.get("error").is_some() {
            return Err(UpstreamError::Protocol(format!("initialize rejected: {}", resp["error"])));
        }
        session
            .send(&json!({ "jsonrpc": "2.0", "method": "notifications/initialized" }))
            .await?;
        Ok(session)
    }

    /// Wait for a free slot in this server's pool. Calls beyond `max_concurrency` queue here.
    pub async fn acquire(&self) -> Result<SemaphorePermit<'_>, UpstreamError> {
        self.permits.acquire().await.map_err(|_| UpstreamError::Io("upstream closed".into()))
    }

    /// Forward one JSON-RPC request and return the upstream response with the caller's id.
    pub async fn call(&self, rpc: &Value, max_bytes: u64) -> Result<Value, UpstreamError> {
        let permit = self.acquire().await?;
        self.call_with_permit(permit, rpc, max_bytes).await
    }

    /// Forward one JSON-RPC request while holding a permit from [`Self::acquire`]. Lets the
    /// caller run a last authorization check after any queue wait and before anything is sent.
    pub async fn call_with_permit(
        &self,
        _permit: SemaphorePermit<'_>,
        rpc: &Value,
        max_bytes: u64,
    ) -> Result<Value, UpstreamError> {
        // a permit guarantees a free slot: every other permit holder holds at most one
        let mut guard = match self.slots.iter().find_map(|s| s.try_lock().ok()) {
            Some(g) => g,
            None => self.slots[0].lock().await,
        };
        let timeout = self.timeout;
        let result = tokio::time::timeout(timeout, async {
            if guard.is_none() {
                *guard = Some(self.spawn(max_bytes).await?);
            }
            let session = guard.as_mut().expect("session present");
            let mut forwarded = rpc.clone();
            let client_id = forwarded.get("id").cloned().unwrap_or(Value::Null);
            if let Some(obj) = forwarded.as_object_mut() {
                obj.remove("id");
            }
            let mut resp = session.request(forwarded, max_bytes).await?;
            resp["id"] = client_id;
            Ok::<Value, UpstreamError>(resp)
        })
        .await;
        match result {
            Ok(Ok(v)) => Ok(v),
            Ok(Err(e)) => {
                // any transport failure leaves the stream in an unknown state: drop (and kill)
                // the child so the next call starts clean
                *guard = None;
                Err(e)
            }
            Err(_) => {
                *guard = None;
                Err(UpstreamError::Timeout(timeout.as_secs()))
            }
        }
    }
}

impl StdioChild {
    async fn send(&mut self, value: &Value) -> Result<(), UpstreamError> {
        let mut line = serde_json::to_vec(value).map_err(|e| UpstreamError::Protocol(e.to_string()))?;
        line.push(b'\n');
        self.stdin.write_all(&line).await.map_err(|e| UpstreamError::Io(e.to_string()))?;
        self.stdin.flush().await.map_err(|e| UpstreamError::Io(e.to_string()))
    }

    /// Read one newline-terminated message with a hard byte ceiling.
    async fn read_message(&mut self, max_bytes: u64) -> Result<Value, UpstreamError> {
        loop {
            let mut buf = Vec::new();
            let limit = max_bytes.saturating_add(1);
            let n = (&mut self.stdout)
                .take(limit)
                .read_until(b'\n', &mut buf)
                .await
                .map_err(|e| UpstreamError::Io(e.to_string()))?;
            if n == 0 {
                return Err(UpstreamError::Io("upstream closed stdout".into()));
            }
            if buf.last() != Some(&b'\n') && n as u64 >= limit {
                return Err(UpstreamError::TooLarge(max_bytes));
            }
            let text = String::from_utf8_lossy(&buf);
            let trimmed = text.trim();
            if trimmed.is_empty() {
                continue;
            }
            return serde_json::from_str(trimmed)
                .map_err(|e| UpstreamError::Protocol(format!("non-json line from upstream: {e}")));
        }
    }

    /// Send a request with a fresh internal id and wait for the matching response, skipping
    /// notifications and refusing server-initiated requests (sampling, roots, elicitation):
    /// the gateway grants upstreams no capabilities back into the client.
    async fn request(&mut self, mut req: Value, max_bytes: u64) -> Result<Value, UpstreamError> {
        let id = self.next_id;
        self.next_id += 1;
        req["id"] = json!(id);
        self.send(&req).await?;
        loop {
            let msg = self.read_message(max_bytes).await?;
            let has_method = msg.get("method").is_some();
            match msg.get("id") {
                Some(mid) if !has_method => {
                    if mid.as_u64() == Some(id) {
                        return Ok(msg);
                    }
                    // stale response to an earlier (timed-out) request: ignore
                }
                Some(mid) if has_method => {
                    let refusal = json!({
                        "jsonrpc": "2.0",
                        "id": mid,
                        "error": { "code": -32601, "message": "wardline gateway does not grant server-initiated requests" },
                    });
                    self.send(&refusal).await?;
                }
                _ => {} // notification: drop
            }
        }
    }
}

/// Where `/mcp` forwards requests for a configured server id.
pub enum McpUpstream {
    Http(String),
    Stdio(Box<StdioUpstream>),
}

impl McpUpstream {
    pub fn describe(&self) -> String {
        match self {
            McpUpstream::Http(url) => format!("http {url}"),
            McpUpstream::Stdio(s) => format!("stdio {}", s.config.command),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn env_expansion() {
        std::env::set_var("WARDLINE_TEST_EXPAND", "abc");
        assert_eq!(expand_env_refs("x-${WARDLINE_TEST_EXPAND}-y"), "x-abc-y");
        assert_eq!(expand_env_refs("${WARDLINE_TEST_MISSING_VAR:-dflt}"), "dflt");
        assert_eq!(expand_env_refs("${WARDLINE_TEST_MISSING_VAR}"), "");
        assert_eq!(expand_env_refs("no refs"), "no refs");
        assert_eq!(expand_env_refs("dangling ${OPEN"), "dangling ${OPEN");
    }
}

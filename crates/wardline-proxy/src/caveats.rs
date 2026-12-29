//! Runtime enforcement of capability caveats (`nb`) at invocation time.
//!
//! Attenuation verification happens at delegation time; this module is the execution-time half:
//! it reads the granted capability's caveats and applies them to the concrete call parameters
//! before any tool runs.

use serde_json::Value;
use thiserror::Error;
use wardline_core::Capability;

#[derive(Debug, Error)]
pub enum CaveatError {
    #[error("caveat violation: {0}")]
    Violation(String),
}

/// Execution-relevant limits extracted from a capability's caveats.
#[derive(Debug, Clone, Default)]
pub struct RuntimeLimits {
    pub max_resp_kb: Option<u64>,
    pub max_bytes: Option<u64>,
}

/// Match a `/`-separated path against a glob pattern supporting `**` (any number of path
/// segments), `*` (any characters within one segment) and `?` (one character).
pub fn glob_match(pattern: &str, path: &str) -> bool {
    let pat_segs: Vec<&str> = pattern.split('/').collect();
    let path_segs: Vec<&str> = path.trim_start_matches('/').split('/').collect();
    match_segments(&pat_segs, &path_segs)
}

fn match_segments(pat: &[&str], path: &[&str]) -> bool {
    if pat.is_empty() {
        return path.is_empty();
    }
    if pat[0] == "**" {
        // consume zero or more path segments
        for skip in 0..=path.len() {
            if match_segments(&pat[1..], &path[skip..]) {
                return true;
            }
        }
        return false;
    }
    if path.is_empty() {
        return false;
    }
    segment_match(pat[0], path[0]) && match_segments(&pat[1..], &path[1..])
}

fn segment_match(pat: &str, seg: &str) -> bool {
    // iterative wildcard matching for * and ? within a single path segment
    let (p, s) = (pat.as_bytes(), seg.as_bytes());
    let (mut pi, mut si) = (0usize, 0usize);
    let (mut star, mut mark) = (usize::MAX, 0usize);
    while si < s.len() {
        if pi < p.len() && (p[pi] == b'?' || p[pi] == s[si]) {
            pi += 1;
            si += 1;
        } else if pi < p.len() && p[pi] == b'*' {
            star = pi;
            mark = si;
            pi += 1;
        } else if star != usize::MAX {
            pi = star + 1;
            mark += 1;
            si = mark;
        } else {
            return false;
        }
    }
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

fn str_list(nb_value: Option<&Value>) -> Vec<String> {
    nb_value
        .and_then(Value::as_array)
        .map(|arr| arr.iter().filter_map(|v| v.as_str().map(String::from)).collect())
        .unwrap_or_default()
}

/// Enforce the runtime caveats of a matched capability against concrete invocation params.
/// Must be called before any tool execution inside `/invoke`. `can` is the ability actually
/// being exercised (not the granted pattern): `tool_names` gates tool *calls*, so it is
/// enforced for `mcp/call` (and `mcp/*` invocations) but skipped for `mcp/list`, where no
/// tool is being invoked and `params.name` is meaningless.
pub fn enforce_runtime_caveats(
    cap: &Capability,
    can: &str,
    params: &Value,
) -> Result<RuntimeLimits, CaveatError> {
    let nb = &cap.nb;
    let mut limits = RuntimeLimits::default();

    if let Some(v) = nb.get("max_resp_kb").and_then(Value::as_u64) {
        limits.max_resp_kb = Some(v);
    }
    if let Some(v) = nb.get("max_bytes").and_then(Value::as_u64) {
        limits.max_bytes = Some(v);
    }

    if cap.with.starts_with("fs://") {
        let path = params.get("path").and_then(Value::as_str).unwrap_or("");

        let allow_ext = str_list(nb.get("allow_ext"));
        if !allow_ext.is_empty() {
            let ext = path.rsplit('.').next().unwrap_or("");
            let has_ext = path.contains('.') && !path.ends_with('.');
            if !has_ext || !allow_ext.iter().any(|e| e == ext) {
                return Err(CaveatError::Violation(format!(
                    "allow_ext: extension '{ext}' of '{path}' is not in the allowlist"
                )));
            }
        }

        for pattern in str_list(nb.get("deny_glob")) {
            if glob_match(&pattern, path) {
                return Err(CaveatError::Violation(format!(
                    "deny_glob: path '{path}' matches denied pattern '{pattern}'"
                )));
            }
        }

        if let Some(max_bytes) = limits.max_bytes {
            let content_len = params
                .get("content")
                .and_then(Value::as_str)
                .map(|c| c.len() as u64)
                .unwrap_or(0);
            if content_len > max_bytes {
                return Err(CaveatError::Violation(format!(
                    "max_bytes: content length {content_len} exceeds {max_bytes}"
                )));
            }
        }
    }

    if cap.with.starts_with("mcp://") && can != "mcp/list" {
        // an absent tool_names caveat is unrestricted; a present one (even empty or malformed)
        // is an allowlist, so `[]` allows no tool
        if let Some(value) = nb.get("tool_names") {
            let tool_names = str_list(Some(value));
            let tool = params
                .get("name")
                .or_else(|| params.get("tool"))
                .and_then(Value::as_str)
                .unwrap_or("");
            if !tool_names.iter().any(|t| t == tool) {
                return Err(CaveatError::Violation(format!(
                    "tool_names: tool '{tool}' is not in the allowlist"
                )));
            }
        }
    }

    if cap.with.starts_with("git://") {
        if let Some(prefix) = nb.get("branch_prefix").and_then(Value::as_str) {
            let branch = params.get("branch").and_then(Value::as_str).unwrap_or("");
            if !branch.starts_with(prefix) {
                return Err(CaveatError::Violation(format!(
                    "branch_prefix: branch '{branch}' does not start with '{prefix}'"
                )));
            }
        }
        if nb.get("no_force").and_then(Value::as_bool) == Some(true)
            && params.get("force").and_then(Value::as_bool) == Some(true)
        {
            return Err(CaveatError::Violation("no_force: force push rejected".into()));
        }
        if nb.get("require_signed").and_then(Value::as_bool) == Some(true)
            && params.get("signed").and_then(Value::as_bool) == Some(false)
        {
            return Err(CaveatError::Violation(
                "require_signed: unsigned commit rejected".into(),
            ));
        }
    }

    Ok(limits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    use std::collections::BTreeMap;

    fn cap_with_nb(with: &str, nb: Value) -> Capability {
        let obj = nb.as_object().unwrap().clone();
        Capability {
            with: with.into(),
            can: "x".into(),
            nb: obj.into_iter().collect::<BTreeMap<_, _>>(),
        }
    }

    #[test]
    fn glob_matching() {
        assert!(glob_match("**/.env*", "src/.env"));
        assert!(glob_match("**/.env*", ".env.local"));
        assert!(glob_match("**/secrets/**", "a/secrets/b.pem"));
        assert!(glob_match("**/secrets/**", "secrets/key"));
        assert!(!glob_match("**/.env*", "src/main.rs"));
        assert!(glob_match("*.rs", "main.rs"));
        assert!(!glob_match("*.rs", "src/main.rs"));
        assert!(glob_match("**/*.pem", "x/y/key.pem"));
    }

    #[test]
    fn fs_allow_ext() {
        let cap = cap_with_nb("fs://workspace/r/", json!({"allow_ext": ["rs", "toml"]}));
        assert!(enforce_runtime_caveats(&cap, "fs/write", &json!({"path": "src/main.rs"})).is_ok());
        assert!(enforce_runtime_caveats(&cap, "fs/write", &json!({"path": "src/evil.sh"})).is_err());
        assert!(enforce_runtime_caveats(&cap, "fs/write", &json!({"path": "noext"})).is_err());
    }

    #[test]
    fn fs_deny_glob() {
        let cap = cap_with_nb("fs://workspace/r/", json!({"deny_glob": ["**/.env*", "**/secrets/**"]}));
        assert!(enforce_runtime_caveats(&cap, "fs/read", &json!({"path": "src/main.rs"})).is_ok());
        assert!(enforce_runtime_caveats(&cap, "fs/read", &json!({"path": "config/.env"})).is_err());
        assert!(enforce_runtime_caveats(&cap, "fs/read", &json!({"path": "secrets/key.pem"})).is_err());
    }

    #[test]
    fn fs_max_bytes() {
        let cap = cap_with_nb("fs://workspace/r/", json!({"max_bytes": 8}));
        assert!(enforce_runtime_caveats(&cap, "fs/write", &json!({"path": "a.rs", "content": "short"})).is_ok());
        assert!(enforce_runtime_caveats(&cap, "fs/write", &json!({"path": "a.rs", "content": "way too long content"})).is_err());
    }

    #[test]
    fn git_caveats() {
        let cap = cap_with_nb(
            "git://github.com/o/r",
            json!({"branch_prefix": "agent-fix/", "no_force": true, "require_signed": true}),
        );
        assert!(enforce_runtime_caveats(&cap, "git/push", &json!({"branch": "agent-fix/x"})).is_ok());
        assert!(enforce_runtime_caveats(&cap, "git/push", &json!({"branch": "main"})).is_err());
        assert!(enforce_runtime_caveats(&cap, "git/push", &json!({"branch": "agent-fix/x", "force": true})).is_err());
        assert!(enforce_runtime_caveats(&cap, "git/push", &json!({"branch": "agent-fix/x", "signed": false})).is_err());
    }

    #[test]
    fn mcp_tool_names() {
        let cap = cap_with_nb("mcp://github/", json!({"tool_names": ["list_issues", "get_issue"]}));
        assert!(enforce_runtime_caveats(&cap, "mcp/call", &json!({"name": "list_issues"})).is_ok());
        assert!(enforce_runtime_caveats(&cap, "mcp/call", &json!({"name": "delete_repo"})).is_err());
        assert!(enforce_runtime_caveats(&cap, "mcp/call", &json!({})).is_err());
        // mcp/list never carries a tool name: the caveat does not apply to listing
        assert!(enforce_runtime_caveats(&cap, "mcp/list", &json!({})).is_ok());
    }

    #[test]
    fn net_limits_extracted() {
        let cap = cap_with_nb("net://http/example.com/", json!({"max_resp_kb": 64}));
        let limits = enforce_runtime_caveats(&cap, "mcp/call", &json!({})).unwrap();
        assert_eq!(limits.max_resp_kb, Some(64));
    }
}

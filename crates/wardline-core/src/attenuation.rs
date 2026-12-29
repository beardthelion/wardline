//! UCAN token model and monotonic attenuation verification.

use std::collections::BTreeMap;
use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::cidutil;
use crate::WardlineError;

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Capability {
    pub with: String,
    pub can: String,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub nb: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct UcanToken {
    pub ucv: String,
    pub iss: String,
    pub aud: String,
    pub nbf: u64,
    pub exp: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nnc: Option<String>,
    #[serde(default)]
    pub att: Vec<Capability>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub fct: BTreeMap<String, Value>,
    #[serde(default)]
    pub prf: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sig: String,
}

impl UcanToken {
    /// Canonical signing bytes: canonical JSON (recursively sorted keys, no whitespace) of the
    /// token with the `sig` field removed. Deterministic regardless of serde_json feature flags.
    pub fn canonical_bytes(&self) -> Vec<u8> {
        self.signing_bytes()
    }

    /// Canonical serialization of the token without its signature. This is the exact byte string
    /// that is signed and hashed for the CID.
    pub fn signing_bytes(&self) -> Vec<u8> {
        let mut t = self.clone();
        t.sig = String::new();
        let value = serde_json::to_value(&t).expect("token serialization is infallible");
        crate::cidutil::canonical_json_bytes(&value)
    }

    /// CIDv1 (raw codec, sha2-256) of the canonical token bytes. Excludes the signature, so a
    /// token's CID is stable before and after signing.
    pub fn compute_cid(&self) -> String {
        self.cid()
    }

    /// CIDv1 (raw codec, sha2-256) of the canonical token bytes. Excludes the signature, so a
    /// token's CID is stable before and after signing.
    pub fn cid(&self) -> String {
        cidutil::cid_for_bytes(cidutil::CODEC_RAW, &self.canonical_bytes())
    }

    /// Parse the `nnc` field of the form `epoch:<N>:<uuid>` into the epoch number.
    pub fn nnc_epoch(&self) -> Option<u64> {
        let nnc = self.nnc.as_deref()?;
        let rest = nnc.strip_prefix("epoch:")?;
        let (num, _) = rest.split_once(':')?;
        num.parse().ok()
    }
}

/// Returns true if `parent` ability covers `child` ability.
pub fn ability_covers(parent: &str, child: &str) -> bool {
    if parent == "*" {
        return true;
    }
    if let Some(ns) = parent.strip_suffix("/*") {
        return child
            .strip_prefix(ns)
            .is_some_and(|rest| rest.starts_with('/') && rest.len() > 1);
    }
    parent == child
}

fn split_uri(uri: &str) -> Result<(&str, &str), WardlineError> {
    uri.split_once("://").ok_or_else(|| {
        WardlineError::Attenuation(format!("capability URI '{uri}' is missing a scheme"))
    })
}

fn has_traversal(path: &str) -> bool {
    path.split('/').any(|seg| seg == "..")
}

/// Strict subpath check: `child` must be `parent` extended by at least one non-empty,
/// traversal-free segment. Parent and child paths are treated as `/`-separated prefixes where a
/// trailing slash on the parent indicates directory semantics.
fn path_is_subpath(parent: &str, child: &str) -> bool {
    if has_traversal(child) {
        return false;
    }
    let parent_norm = parent.trim_end_matches('/');
    let child_norm = child.trim_end_matches('/');
    if parent_norm.is_empty() {
        // parent is the root path: any traversal-free child is a subpath
        return !child_norm.is_empty();
    }
    child_norm.len() > parent_norm.len()
        && child_norm.starts_with(parent_norm)
        && child_norm.as_bytes()[parent_norm.len()] == b'/'
}

/// Resource containment for the `fs`, `git` and `net` URI schemes.
pub fn resource_contained(parent: &str, child: &str) -> Result<bool, WardlineError> {
    if has_traversal(child) {
        return Err(WardlineError::Attenuation(format!(
            "child resource '{child}' contains '..' path traversal"
        )));
    }
    let (p_scheme, p_rest) = split_uri(parent)?;
    let (c_scheme, c_rest) = split_uri(child)?;
    if p_scheme != c_scheme {
        return Ok(false);
    }
    match p_scheme {
        "fs" => {
            // fs://workspace/<repo>/<subpath>: child path must be a strict subpath of parent path.
            Ok(path_is_subpath(p_rest, c_rest))
        }
        "git" => {
            // git://github.com/<owner>/<repo>: exact repo match required.
            Ok(p_rest.trim_end_matches('/') == c_rest.trim_end_matches('/'))
        }
        "net" => {
            // net://<proto>/<target-host>[:port]/<path-prefix> — strict shared parser:
            // rejects userinfo smuggling, query/fragment smuggling, empty hosts, traversal.
            let parent_parsed = crate::neturi::ParsedNetUri::parse(parent)?;
            let child_parsed = crate::neturi::ParsedNetUri::parse(child)?;
            Ok(crate::neturi::net_uri_contained(&parent_parsed, &child_parsed))
        }
        "mcp" => {
            // mcp://<server-id>/<tool-or-prefix> — exact server match, tool prefix containment
            let parent_parsed = crate::neturi::ParsedMcpUri::parse(parent)?;
            let child_parsed = crate::neturi::ParsedMcpUri::parse(child)?;
            Ok(crate::neturi::mcp_uri_contained(&parent_parsed, &child_parsed))
        }
        other => Err(WardlineError::Attenuation(format!(
            "unsupported capability scheme '{other}'"
        ))),
    }
}

const ALLOWLIST_KEYS: &[&str] = &["allow_ext", "allow_bins", "tool_names"];
const DENYLIST_KEYS: &[&str] = &["deny_glob"];
const NUMERIC_CEILING_KEYS: &[&str] = &["max_bytes", "max_cpu_sec", "max_resp_kb", "rate_per_min"];
const PREFIX_KEYS: &[&str] = &["branch_prefix"];
const SAFETY_BOOL_KEYS: &[&str] = &["no_force", "require_signed", "block_private_ip"];

fn as_string_set(v: &Value) -> Option<BTreeSet<String>> {
    v.as_array()?.iter().map(|x| x.as_str().map(String::from)).collect()
}

/// Caveat (`nb`) monotonic narrowing: every constraint present in the parent must be present in
/// the child in a form that is at least as strict.
pub fn caveats_narrowed(
    parent: &BTreeMap<String, Value>,
    child: &BTreeMap<String, Value>,
) -> Result<(), WardlineError> {
    for (key, p_val) in parent {
        let err = |msg: &str| {
            WardlineError::Attenuation(format!("caveat '{key}': {msg}"))
        };
        let c_val = child
            .get(key)
            .ok_or_else(|| err("present in parent but missing in child"))?;

        if ALLOWLIST_KEYS.contains(&key.as_str()) {
            let p_set = as_string_set(p_val).ok_or_else(|| err("parent value is not a string array"))?;
            let c_set = as_string_set(c_val).ok_or_else(|| err("child value is not a string array"))?;
            if !c_set.is_subset(&p_set) {
                return Err(err("child allowlist is not a subset of parent allowlist"));
            }
        } else if DENYLIST_KEYS.contains(&key.as_str()) {
            let p_set = as_string_set(p_val).ok_or_else(|| err("parent value is not a string array"))?;
            let c_set = as_string_set(c_val).ok_or_else(|| err("child value is not a string array"))?;
            if !c_set.is_superset(&p_set) {
                return Err(err("child denylist is not a superset of parent denylist"));
            }
        } else if NUMERIC_CEILING_KEYS.contains(&key.as_str()) {
            let p = p_val.as_u64().ok_or_else(|| err("parent value is not an integer"))?;
            let c = c_val.as_u64().ok_or_else(|| err("child value is not an integer"))?;
            if c > p {
                return Err(err("child ceiling exceeds parent ceiling"));
            }
        } else if PREFIX_KEYS.contains(&key.as_str()) {
            let p = p_val.as_str().ok_or_else(|| err("parent value is not a string"))?;
            let c = c_val.as_str().ok_or_else(|| err("child value is not a string"))?;
            if !c.starts_with(p) {
                return Err(err("child value does not extend parent prefix"));
            }
        } else if SAFETY_BOOL_KEYS.contains(&key.as_str()) {
            let p = p_val.as_bool().ok_or_else(|| err("parent value is not a boolean"))?;
            let c = c_val.as_bool().ok_or_else(|| err("child value is not a boolean"))?;
            if p && !c {
                return Err(err("safety boolean cannot be relaxed from true to false"));
            }
        } else if c_val != p_val {
            return Err(err("unknown parent caveat must be carried into the child unchanged"));
        }
    }
    Ok(())
}

/// Verify a single delegation hop: `child` must be a strict monotonic attenuation of `parent`.
pub fn verify_delegation_hop(parent: &UcanToken, child: &UcanToken) -> Result<(), WardlineError> {
    if parent.aud != child.iss {
        return Err(WardlineError::Attenuation(format!(
            "principal mismatch: parent aud '{}' != child iss '{}'",
            parent.aud, child.iss
        )));
    }
    if child.nbf < parent.nbf {
        return Err(WardlineError::Attenuation(
            "child nbf is earlier than parent nbf".into(),
        ));
    }
    if child.exp > parent.exp {
        return Err(WardlineError::Attenuation(
            "child exp is later than parent exp".into(),
        ));
    }
    // epoch monotonicity: a child may not drop or lower its parent's epoch, otherwise it could
    // escape an epoch watermark that invalidates the parent
    if let Some(parent_epoch) = parent.nnc_epoch() {
        match child.nnc_epoch() {
            Some(child_epoch) if child_epoch >= parent_epoch => {}
            Some(child_epoch) => {
                return Err(WardlineError::Attenuation(format!(
                    "child epoch {child_epoch} is lower than parent epoch {parent_epoch}"
                )));
            }
            None => {
                return Err(WardlineError::Attenuation(format!(
                    "child drops parent epoch {parent_epoch}: missing or unparseable nnc"
                )));
            }
        }
    }
    for child_cap in &child.att {
        // traversal in child paths is a hard error regardless of coverage
        if has_traversal(&child_cap.with) {
            return Err(WardlineError::Attenuation(format!(
                "child resource '{}' contains '..' path traversal",
                child_cap.with
            )));
        }
        let covered = parent.att.iter().any(|parent_cap| {
            ability_covers(&parent_cap.can, &child_cap.can)
                && resource_contained(&parent_cap.with, &child_cap.with).unwrap_or(false)
                && caveats_narrowed(&parent_cap.nb, &child_cap.nb).is_ok()
        });
        if !covered {
            return Err(WardlineError::Attenuation(format!(
                "child capability '{} {}' is not covered by any parent capability",
                child_cap.with, child_cap.can
            )));
        }
    }
    Ok(())
}

/// Find the first capability in the token's `att` that grants the requested with/can pair.
pub fn find_granting_capability<'a>(
    token: &'a UcanToken,
    with: &str,
    can: &str,
) -> Option<&'a Capability> {
    token
        .att
        .iter()
        .find(|cap| ability_covers(&cap.can, can) && resource_contained(&cap.with, with).unwrap_or(false))
}

/// Check that a token's own `att` grants the requested capability (with/can pair).
pub fn capability_granted(token: &UcanToken, with: &str, can: &str) -> Result<(), WardlineError> {
    let granted = token.att.iter().any(|cap| {
        ability_covers(&cap.can, can) && resource_contained(&cap.with, with).unwrap_or(false)
    });
    if granted {
        // propagate traversal rejection
        for cap in &token.att {
            if ability_covers(&cap.can, can) {
                resource_contained(&cap.with, with)?;
            }
        }
        Ok(())
    } else {
        Err(WardlineError::NotAuthorized(format!(
            "capability '{with}' / '{can}' is not granted by the presented token"
        )))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn cap(with: &str, can: &str, nb: &[(&str, Value)]) -> Capability {
        Capability {
            with: with.into(),
            can: can.into(),
            nb: nb.iter().map(|(k, v)| (k.to_string(), v.clone())).collect(),
        }
    }

    fn token(iss: &str, aud: &str, nbf: u64, exp: u64, att: Vec<Capability>) -> UcanToken {
        UcanToken {
            ucv: "0.10.0".into(),
            iss: iss.into(),
            aud: aud.into(),
            nbf,
            exp,
            nnc: None,
            att,
            fct: BTreeMap::new(),
            prf: vec![],
            sig: String::new(),
        }
    }

    #[test]
    fn ability_subsumption() {
        assert!(ability_covers("*", "fs/write"));
        assert!(ability_covers("fs/*", "fs/write"));
        assert!(ability_covers("fs/write", "fs/write"));
        assert!(!ability_covers("fs/write", "fs/read"));
        assert!(!ability_covers("fs/*", "git/push"));
        assert!(!ability_covers("fs/", "fs/write"));
    }

    #[test]
    fn rejects_path_traversal() {
        let parent = token("a", "b", 0, 100, vec![cap("fs://workspace/repo/", "*", &[])]);
        let child = token("b", "c", 0, 100, vec![cap("fs://workspace/repo/../../.env", "fs/read", &[])]);
        assert!(verify_delegation_hop(&parent, &child).is_err());
    }

    #[test]
    fn allows_subpath_narrowing() {
        let parent = token("a", "b", 0, 100, vec![cap("fs://workspace/repo/", "fs/*", &[])]);
        let child = token("b", "c", 0, 100, vec![cap("fs://workspace/repo/src/", "fs/read", &[])]);
        verify_delegation_hop(&parent, &child).unwrap();
    }

    #[test]
    fn branch_prefix_narrowing() {
        let parent = token(
            "a", "b", 0, 100,
            vec![cap("git://github.com/o/r", "git/push", &[("branch_prefix", json!("agent-fix/"))])],
        );
        let child = token(
            "b", "c", 0, 100,
            vec![cap("git://github.com/o/r", "git/push", &[("branch_prefix", json!("agent-fix/issue-418"))])],
        );
        verify_delegation_hop(&parent, &child).unwrap();
    }

    #[test]
    fn rejects_ceiling_increase() {
        let parent = token("a", "b", 0, 100, vec![cap("fs://workspace/r/", "*", &[("max_bytes", json!(1024))])]);
        let child = token("b", "c", 0, 100, vec![cap("fs://workspace/r/x", "fs/write", &[("max_bytes", json!(2048))])]);
        assert!(verify_delegation_hop(&parent, &child).is_err());
    }

    #[test]
    fn rejects_denylist_shrink() {
        let parent = token("a", "b", 0, 100, vec![cap("fs://workspace/r/", "*", &[("deny_glob", json!(["*.pem", "*.key"]))])]);
        let child = token("b", "c", 0, 100, vec![cap("fs://workspace/r/x", "fs/read", &[("deny_glob", json!(["*.pem"]))])]);
        assert!(verify_delegation_hop(&parent, &child).is_err());
    }

    #[test]
    fn rejects_safety_bool_relaxation() {
        let parent = token("a", "b", 0, 100, vec![cap("net://http/example.com/", "*", &[("block_private_ip", json!(true))])]);
        let child = token("b", "c", 0, 100, vec![cap("net://http/example.com/a", "net/get", &[("block_private_ip", json!(false))])]);
        assert!(verify_delegation_hop(&parent, &child).is_err());
    }

    #[test]
    fn rejects_allowlist_widening() {
        let parent = token("a", "b", 0, 100, vec![cap("fs://workspace/r/", "*", &[("allow_ext", json!(["rs", "toml"]))])]);
        let child = token("b", "c", 0, 100, vec![cap("fs://workspace/r/x", "fs/write", &[("allow_ext", json!(["rs", "toml", "exe"]))])]);
        assert!(verify_delegation_hop(&parent, &child).is_err());
    }

    #[test]
    fn rejects_principal_mismatch_and_expiry_widening() {
        let parent = token("a", "b", 10, 100, vec![cap("fs://workspace/r/", "*", &[])]);
        let wrong_iss = token("x", "c", 10, 100, vec![cap("fs://workspace/r/x", "fs/read", &[])]);
        assert!(verify_delegation_hop(&parent, &wrong_iss).is_err());
        let wider_exp = token("b", "c", 10, 200, vec![cap("fs://workspace/r/x", "fs/read", &[])]);
        assert!(verify_delegation_hop(&parent, &wider_exp).is_err());
        let earlier_nbf = token("b", "c", 5, 100, vec![cap("fs://workspace/r/x", "fs/read", &[])]);
        assert!(verify_delegation_hop(&parent, &earlier_nbf).is_err());
    }

    #[test]
    fn rejects_unknown_caveat_mutation() {
        let parent = token("a", "b", 0, 100, vec![cap("fs://workspace/r/", "*", &[("custom", json!("v1"))])]);
        let child = token("b", "c", 0, 100, vec![cap("fs://workspace/r/x", "fs/read", &[("custom", json!("v2"))])]);
        assert!(verify_delegation_hop(&parent, &child).is_err());
    }

    #[test]
    fn net_scheme_rules() {
        assert!(resource_contained("net://http/example.com/api/", "net://http/example.com/api/v1").unwrap());
        assert!(!resource_contained("net://http/example.com/api/", "net://https/example.com/api/v1").unwrap());
        assert!(!resource_contained("net://http/example.com/api/", "net://http/other.com/api/v1").unwrap());
        assert!(resource_contained("net://http/example.com/", "net://http/example.com/anything").unwrap());
    }

    #[test]
    fn git_requires_exact_repo() {
        assert!(resource_contained("git://github.com/o/r", "git://github.com/o/r").unwrap());
        assert!(!resource_contained("git://github.com/o/r", "git://github.com/o/r2").unwrap());
    }

    #[test]
    fn nnc_epoch_parsing() {
        let mut t = token("a", "b", 0, 1, vec![]);
        assert_eq!(t.nnc_epoch(), None);
        t.nnc = Some("epoch:14:3f8a1c".into());
        assert_eq!(t.nnc_epoch(), Some(14));
    }
}

//! Shared strict parser for `net://<scheme>/<host>[:<port>]/<path>` capability URIs.
//!
//! Rejects userinfo smuggling (`@`), query strings (`?`), fragments (`#`), empty hosts,
//! and `..` path traversal segments. Used by both attenuation verification in `wardline-core`
//! and the SSRF egress guard in `wardline-proxy` so both enforce the exact same grammar.

use crate::WardlineError;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedNetUri {
    pub scheme: String,
    pub host: String,
    pub port: Option<u16>,
    pub path: String,
}

impl ParsedNetUri {
    pub fn parse(uri: &str) -> Result<Self, WardlineError> {
        let invalid = |msg: &str| WardlineError::Attenuation(format!("invalid net uri '{uri}': {msg}"));
        let rest = uri
            .strip_prefix("net://")
            .ok_or_else(|| invalid("missing net:// prefix"))?;
        if rest.contains('@') {
            return Err(invalid("userinfo '@' is not allowed"));
        }
        if rest.contains('?') {
            return Err(invalid("query strings are not allowed"));
        }
        if rest.contains('#') {
            return Err(invalid("fragments are not allowed"));
        }
        let mut it = rest.splitn(3, '/');
        let scheme = it.next().unwrap_or_default().to_string();
        if scheme.is_empty() {
            return Err(invalid("empty scheme"));
        }
        let hostport = it.next().ok_or_else(|| invalid("missing host"))?;
        if hostport.is_empty() {
            return Err(invalid("empty host"));
        }
        let (host, port) = match hostport.split_once(':') {
            Some((h, p)) => {
                if h.is_empty() {
                    return Err(invalid("empty host"));
                }
                let port: u16 = p.parse().map_err(|_| invalid("invalid port"))?;
                (h.to_string(), Some(port))
            }
            None => (hostport.to_string(), None),
        };
        let path = it.next().unwrap_or("").to_string();
        if path.split('/').any(|seg| seg == "..") {
            return Err(invalid("path contains '..' traversal"));
        }
        Ok(Self { scheme, host, port, path })
    }
}

fn path_segments_contained(parent: &str, child: &str) -> bool {
    let parent_norm = parent.trim_end_matches('/');
    let child_norm = child.trim_end_matches('/');
    if parent_norm.is_empty() {
        return true; // host root: everything beneath is contained
    }
    if child_norm == parent_norm {
        return true; // exact resource match is contained
    }
    child_norm.len() > parent_norm.len()
        && child_norm.starts_with(parent_norm)
        && child_norm.as_bytes()[parent_norm.len()] == b'/'
}

/// Net-uri containment: exact (scheme, host, port) equality plus strict path-segment subsumption.
pub fn net_uri_contained(parent: &ParsedNetUri, child: &ParsedNetUri) -> bool {
    parent.scheme == child.scheme
        && parent.host == child.host
        && parent.port == child.port
        && path_segments_contained(&parent.path, &child.path)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_smuggling() {
        assert!(ParsedNetUri::parse("net://https/api.github.com@evil.com/").is_err());
        assert!(ParsedNetUri::parse("net://https/api.github.com@127.0.0.1/").is_err());
        assert!(ParsedNetUri::parse("net://https/example.com/path?x=1").is_err());
        assert!(ParsedNetUri::parse("net://https/example.com/path#frag").is_err());
        assert!(ParsedNetUri::parse("net://https//path").is_err());
        assert!(ParsedNetUri::parse("net://https/example.com/../x").is_err());
        assert!(ParsedNetUri::parse("net:///example.com/").is_err());
    }

    #[test]
    fn parses_host_and_port() {
        let p = ParsedNetUri::parse("net://https/api.github.com:8443/repos").unwrap();
        assert_eq!(p.scheme, "https");
        assert_eq!(p.host, "api.github.com");
        assert_eq!(p.port, Some(8443));
        assert_eq!(p.path, "repos");
        let p = ParsedNetUri::parse("net://http/example.com/").unwrap();
        assert_eq!(p.port, None);
        assert_eq!(p.path, "");
    }

    #[test]
    fn containment_rules() {
        let parent = ParsedNetUri::parse("net://https/example.com/api").unwrap();
        let child = ParsedNetUri::parse("net://https/example.com/api/v1").unwrap();
        assert!(net_uri_contained(&parent, &child));
        assert!(net_uri_contained(&parent, &parent.clone()));

        let other_port = ParsedNetUri::parse("net://https/example.com:8443/api/v1").unwrap();
        assert!(!net_uri_contained(&parent, &other_port));
        let other_host = ParsedNetUri::parse("net://https/evil.com/api/v1").unwrap();
        assert!(!net_uri_contained(&parent, &other_host));
        let other_scheme = ParsedNetUri::parse("net://http/example.com/api/v1").unwrap();
        assert!(!net_uri_contained(&parent, &other_scheme));
        // sibling prefix is not a subpath
        let sibling = ParsedNetUri::parse("net://https/example.com/apiary").unwrap();
        assert!(!net_uri_contained(&parent, &sibling));
    }
}

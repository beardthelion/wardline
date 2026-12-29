//! SSRF egress guard: DNS resolution, IP classification, and pinned-socket HTTP clients.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use thiserror::Error;

#[derive(Debug, Error)]
pub enum SsrfError {
    #[error("blocked non-public IP address: {0}")]
    BlockedIp(IpAddr),
    #[error("dns resolution failed for {host}: {reason}")]
    Dns { host: String, reason: String },
    #[error("invalid target url: {0}")]
    InvalidUrl(String),
}

fn ipv4_is_public(ip: &Ipv4Addr) -> bool {
    let o = ip.octets();
    if o[0] == 0 {
        return false; // "this network" / unspecified-ish
    }
    if ip.is_loopback() {
        return false; // 127.0.0.0/8
    }
    if ip.is_private() {
        return false; // 10/8, 172.16/12, 192.168/16
    }
    if ip.is_link_local() {
        return false; // 169.254.0.0/16
    }
    if o[0] == 100 && (64..=127).contains(&o[1]) {
        return false; // CGNAT 100.64.0.0/10
    }
    if ip.is_multicast() {
        return false; // 224.0.0.0/4
    }
    if o[0] >= 240 {
        return false; // reserved / broadcast 240.0.0.0/4 + 255.255.255.255
    }
    if ip.is_unspecified() {
        return false;
    }
    // 192.0.0.0/24 IETF protocol assignments, 192.0.2/24, 198.51.100/24, 203.0.113/24 (TEST-NET)
    if o[0] == 192 && o[1] == 0 && (o[2] == 0 || o[2] == 2) {
        return false;
    }
    if o[0] == 198 && o[1] == 51 && o[2] == 100 {
        return false; // TEST-NET-2
    }
    if o[0] == 198 && (o[1] == 18 || o[1] == 19) {
        return false; // benchmarking 198.18.0.0/15
    }
    if o[0] == 203 && o[1] == 0 && o[2] == 113 {
        return false; // TEST-NET-3
    }
    true
}

fn ipv6_is_public(ip: &Ipv6Addr) -> bool {
    if let Some(v4) = ip.to_ipv4_mapped() {
        return ipv4_is_public(&v4);
    }
    if ip.is_loopback() || ip.is_unspecified() || ip.is_multicast() {
        return false; // ::1, ::, ff00::/8
    }
    let segs = ip.segments();
    if segs[0] & 0xffc0 == 0xfe80 {
        return false; // link-local fe80::/10
    }
    if segs[0] & 0xfe00 == 0xfc00 {
        return false; // unique-local fc00::/7
    }
    true
}

pub fn ip_is_public(ip: &IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => ipv4_is_public(v4),
        IpAddr::V6(v6) => ipv6_is_public(v6),
    }
}

/// Resolve `host` (with `port`) and return the first public socket address. Fails closed: any
/// resolution error or the absence of a public address is a hard error, and if ANY resolved
/// address is non-public the target is rejected (DNS rebinding hedge).
pub async fn resolve_public(host: &str, port: u16) -> Result<SocketAddr, SsrfError> {
    resolve_host(host, port, true).await
}

/// Resolve a host with optional private-IP enforcement. `require_public` must stay `true` for
/// attacker-influenced targets; operator-pinned upstreams (e.g. configured MCP servers) may
/// explicitly opt out for loopback/internal deployments.
pub async fn resolve_host(host: &str, port: u16, require_public: bool) -> Result<SocketAddr, SsrfError> {
    let lookup = format!("{host}:{port}");
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host(&lookup)
        .await
        .map_err(|e| SsrfError::Dns { host: host.into(), reason: e.to_string() })?
        .collect();
    if addrs.is_empty() {
        return Err(SsrfError::Dns { host: host.into(), reason: "no addresses".into() });
    }
    if require_public {
        for addr in &addrs {
            if !ip_is_public(&addr.ip()) {
                return Err(SsrfError::BlockedIp(addr.ip()));
            }
        }
    }
    addrs
        .first()
        .copied()
        .ok_or_else(|| SsrfError::Dns { host: host.into(), reason: "no addresses".into() })
}

/// Read a response body stream with a hard byte ceiling. Returns (bytes, truncated); when the
/// ceiling is hit the stream is dropped immediately so the rest is never buffered.
pub async fn read_bounded<S, E>(mut stream: S, max_bytes: u64) -> Result<(Vec<u8>, bool), SsrfError>
where
    S: futures_util::Stream<Item = Result<bytes::Bytes, E>> + Unpin,
    E: std::fmt::Display,
{
    use futures_util::StreamExt;
    let mut body = Vec::new();
    let mut truncated = false;
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| SsrfError::InvalidUrl(format!("body read failed: {e}")))?;
        let remaining = max_bytes.saturating_sub(body.len() as u64) as usize;
        if chunk.len() > remaining {
            body.extend_from_slice(&chunk[..remaining]);
            truncated = true;
            break; // hard ceiling: abort before buffering the rest
        }
        body.extend_from_slice(&chunk);
    }
    Ok((body, truncated))
}

/// Build a reqwest client that pins `host` to the validated socket address and never follows
/// redirects (redirects are a classic SSRF guard bypass).
pub fn pinned_client(host: &str, addr: SocketAddr) -> Result<reqwest::Client, SsrfError> {
    reqwest::Client::builder()
        .resolve(host, addr)
        .redirect(reqwest::redirect::Policy::none())
        .build()
        .map_err(|e| SsrfError::InvalidUrl(format!("client build failed: {e}")))
}

pub struct PinnedFetchResult {
    pub status: u16,
    pub body: bytes::Bytes,
    pub truncated: bool,
    pub pinned_addr: SocketAddr,
}

/// Map a validated `net://` capability URI plus a request path into an http(s) URL.
/// Uses the shared strict parser from wardline-core, so userinfo/query/fragment smuggling
/// and traversal are rejected before a URL is ever constructed.
pub fn map_net_uri_to_url(
    parsed: &wardline_core::ParsedNetUri,
    request_path: &str,
    default_port: u16,
) -> Result<(url::Url, String, u16), SsrfError> {
    let port = parsed.port.unwrap_or(default_port);
    let path = request_path.trim_start_matches('/');
    if path.split('/').any(|seg| seg == "..") {
        return Err(SsrfError::InvalidUrl("path traversal in request path".into()));
    }
    if path.contains('@') || path.contains('?') || path.contains('#') {
        return Err(SsrfError::InvalidUrl("smuggling characters in request path".into()));
    }
    let url_str = format!("{}://{}:{port}/{path}", parsed.scheme, parsed.host);
    let url = url::Url::parse(&url_str).map_err(|e| SsrfError::InvalidUrl(e.to_string()))?;
    if url.host_str() != Some(parsed.host.as_str()) {
        return Err(SsrfError::InvalidUrl("url host mismatch after parse".into()));
    }
    Ok((url, parsed.host.clone(), port))
}

/// HTTP method for proxied egress.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinnedMethod {
    Get,
    Post,
}

/// Fetch a URL through the SSRF guard: resolve + classify + pin the socket, disable redirects,
/// forward an allowlisted set of request headers and an optional body, and stream the response
/// with a hard byte ceiling so oversized responses are aborted before buffering into memory.
#[allow(clippy::too_many_arguments)]
pub async fn fetch_pinned(
    parsed: &wardline_core::ParsedNetUri,
    request_path: &str,
    default_port: u16,
    max_bytes: u64,
    method: PinnedMethod,
    headers: &[(String, String)],
    body: Option<bytes::Bytes>,
    require_public: bool,
) -> Result<PinnedFetchResult, SsrfError> {
    let (url, host, port) = map_net_uri_to_url(parsed, request_path, default_port)?;
    let addr = resolve_host(&host, port, require_public).await?;
    let client = pinned_client(&host, addr)?;
    let mut builder = match method {
        PinnedMethod::Get => client.get(url),
        PinnedMethod::Post => client.post(url),
    };
    for (name, value) in headers {
        builder = builder.header(name, value);
    }
    if let Some(body) = body {
        builder = builder.body(body);
    }
    let resp = builder
        .send()
        .await
        .map_err(|e| SsrfError::InvalidUrl(format!("egress failed: {e}")))?;
    let status = resp.status().as_u16();
    let (body, truncated) = read_bounded(resp.bytes_stream(), max_bytes).await?;
    Ok(PinnedFetchResult {
        status,
        body: bytes::Bytes::from(body),
        truncated,
        pinned_addr: addr,
    })
}

/// POST JSON to an operator-configured upstream URL (e.g. an MCP server) through the same
/// pinning machinery: DNS resolved up front, socket pinned into the client, redirects disabled,
/// response streamed with a hard byte ceiling. Unlike egress, the target comes from operator
/// configuration rather than caller input; `require_public` controls private-IP enforcement.
pub async fn fetch_url_pinned(
    url: &str,
    max_bytes: u64,
    headers: &[(String, String)],
    body: bytes::Bytes,
    require_public: bool,
) -> Result<PinnedFetchResult, SsrfError> {
    let parsed = url::Url::parse(url).map_err(|e| SsrfError::InvalidUrl(e.to_string()))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| SsrfError::InvalidUrl("url has no host".into()))?
        .to_string();
    let port = parsed.port_or_known_default().unwrap_or(80);
    let addr = resolve_host(&host, port, require_public).await?;
    let client = pinned_client(&host, addr)?;
    let mut builder = client.post(parsed.as_str());
    for (name, value) in headers {
        builder = builder.header(name, value);
    }
    let resp = builder
        .body(body)
        .send()
        .await
        .map_err(|e| SsrfError::InvalidUrl(format!("upstream failed: {e}")))?;
    let status = resp.status().as_u16();
    let (body, truncated) = read_bounded(resp.bytes_stream(), max_bytes).await?;
    Ok(PinnedFetchResult {
        status,
        body: bytes::Bytes::from(body),
        truncated,
        pinned_addr: addr,
    })
}

/// URL schemes treated as egress-capable when they appear inside MCP tool arguments.
const ARG_URL_SCHEMES: [&str; 6] = ["http://", "https://", "ws://", "wss://", "ftp://", "gopher://"];
/// Upper bound on URLs inspected per tool call; more than this fails closed.
pub const MAX_ARG_URLS: usize = 64;

/// Collect every egress-capable URL embedded anywhere in a JSON value (keys excluded): whole
/// strings, and URLs embedded in free text such as "please fetch http://...".
pub fn extract_arg_urls(value: &serde_json::Value, out: &mut Vec<String>) {
    match value {
        serde_json::Value::String(s) => {
            let lower = s.to_ascii_lowercase();
            for scheme in ARG_URL_SCHEMES {
                let mut from = 0;
                while let Some(pos) = lower[from..].find(scheme) {
                    let start = from + pos;
                    let end = s[start..]
                        .find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '<' | '>' | '`'))
                        .map(|e| start + e)
                        .unwrap_or(s.len());
                    out.push(s[start..end].to_string());
                    from = end.max(start + scheme.len());
                }
            }
        }
        serde_json::Value::Array(items) => items.iter().for_each(|v| extract_arg_urls(v, out)),
        serde_json::Value::Object(map) => map.values().for_each(|v| extract_arg_urls(v, out)),
        _ => {}
    }
}

/// Check one URL found in tool arguments. IP-literal hosts (including WHATWG-normalized forms
/// such as `http://2852039166/` and `http://0xa9fea9fe/`) are classified directly; hostnames are
/// resolved and rejected if any address is non-public. Hosts that do not resolve are allowed:
/// the upstream server shares this resolver and cannot reach them either.
pub async fn check_arg_url(raw: &str) -> Result<(), SsrfError> {
    let parsed = match url::Url::parse(raw) {
        Ok(u) => u,
        // not a parseable url: nothing an upstream could dial
        Err(_) => return Ok(()),
    };
    let port = parsed.port_or_known_default().unwrap_or(80);
    match parsed.host() {
        Some(url::Host::Ipv4(ip)) => {
            let ip = IpAddr::V4(ip);
            if !ip_is_public(&ip) {
                return Err(SsrfError::BlockedIp(ip));
            }
        }
        Some(url::Host::Ipv6(ip)) => {
            let ip = IpAddr::V6(ip);
            if !ip_is_public(&ip) {
                return Err(SsrfError::BlockedIp(ip));
            }
        }
        Some(url::Host::Domain(host)) => {
            let lookup = tokio::time::timeout(
                std::time::Duration::from_secs(3),
                tokio::net::lookup_host(format!("{host}:{port}")),
            )
            .await;
            if let Ok(Ok(addrs)) = lookup {
                for addr in addrs {
                    if !ip_is_public(&addr.ip()) {
                        return Err(SsrfError::BlockedIp(addr.ip()));
                    }
                }
            }
        }
        None => {}
    }
    Ok(())
}

/// An operator-approved exception to the tool-argument guard: a host (as written in the URL,
/// after WHATWG normalization) and optionally one port. Matching is literal on the URL's host,
/// never on what it resolves to, so allowing `localhost` does not allow `evil.example` that
/// happens to resolve to 127.0.0.1.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ArgHost {
    /// normalized host as `url::Url::host_str` renders it (IPv6 in brackets)
    pub host: String,
    /// `None` = any port
    pub port: Option<u16>,
}

impl ArgHost {
    /// Parse `host`, `host:port`, `1.2.3.4`, `[::1]` or `[::1]:8080`.
    pub fn parse(entry: &str) -> Result<Self, String> {
        let entry = entry.trim();
        if entry.is_empty() || entry.contains(['/', '@', '?', '#', '*', ' ']) {
            return Err(format!("'{entry}' is not a host or host:port (no schemes, paths or wildcards)"));
        }
        let (host_part, port) = match entry.rsplit_once(':') {
            Some((h, p)) if !h.is_empty() && !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) && (!h.contains(':') || h.ends_with(']')) => {
                let port: u16 = p.parse().map_err(|_| format!("'{entry}': port out of range"))?;
                (h, Some(port))
            }
            _ => (entry, None),
        };
        let parsed = url::Url::parse(&format!("http://{host_part}/"))
            .map_err(|e| format!("'{entry}' is not a valid host ({e}); bracket IPv6 addresses like [::1]"))?;
        let host = parsed.host_str().ok_or_else(|| format!("'{entry}' has no host"))?.to_string();
        Ok(Self { host, port })
    }

    fn matches(&self, url: &url::Url) -> bool {
        url.host_str() == Some(self.host.as_str())
            && self.port.is_none_or(|p| url.port_or_known_default() == Some(p))
    }
}

impl std::fmt::Display for ArgHost {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.port {
            Some(p) => write!(f, "{}:{p}", self.host),
            None => f.write_str(&self.host),
        }
    }
}

/// Defense-in-depth egress guard for MCP tool calls: reject a call whose arguments reference a
/// loopback, private, link-local (cloud metadata), CGNAT or otherwise non-public address.
///
/// This cannot pin the socket the upstream later opens (the upstream resolves again), so it is a
/// pre-flight filter against prompt-injected SSRF, not a substitute for the `net://` egress
/// proxy, which does pin.
pub async fn scan_tool_args(args: &serde_json::Value) -> Result<(), SsrfError> {
    scan_tool_args_with(args, &[]).await
}

/// [`scan_tool_args`] with per-server exceptions: URLs whose literal host (and port, when the
/// exception names one) match an [`ArgHost`] are not checked.
pub async fn scan_tool_args_with(args: &serde_json::Value, allow: &[ArgHost]) -> Result<(), SsrfError> {
    let mut urls = Vec::new();
    extract_arg_urls(args, &mut urls);
    if urls.len() > MAX_ARG_URLS {
        return Err(SsrfError::InvalidUrl(format!(
            "tool arguments reference {} urls (limit {MAX_ARG_URLS})",
            urls.len()
        )));
    }
    for u in &urls {
        if !allow.is_empty() {
            if let Ok(parsed) = url::Url::parse(u) {
                if allow.iter().any(|a| a.matches(&parsed)) {
                    continue;
                }
            }
        }
        check_arg_url(u).await?;
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_ipv4() {
        let blocked = [
            "127.0.0.1", "127.53.1.1", "10.0.0.5", "172.16.0.1", "172.31.255.1", "192.168.1.1",
            "169.254.169.254", "100.64.0.1", "100.127.255.255", "0.0.0.0", "224.0.0.1",
            "255.255.255.255", "192.0.2.1", "198.51.100.1", "203.0.113.1", "198.18.0.1",
        ];
        for ip in blocked {
            assert!(!ip_is_public(&ip.parse().unwrap()), "{ip} should be blocked");
        }
        let allowed = ["8.8.8.8", "1.1.1.1", "172.15.0.1", "172.32.0.1", "100.63.255.1", "100.128.0.1"];
        for ip in allowed {
            assert!(ip_is_public(&ip.parse().unwrap()), "{ip} should be allowed");
        }
    }

    #[test]
    fn classifies_ipv6() {
        let blocked = ["::1", "::", "fe80::1", "fe80::ffff", "fc00::1", "fd00::1", "ff02::1", "::ffff:127.0.0.1", "::ffff:10.0.0.1"];
        for ip in blocked {
            assert!(!ip_is_public(&ip.parse().unwrap()), "{ip} should be blocked");
        }
        let allowed = ["2606:4700:4700::1111", "2001:4860:4860::8888"];
        for ip in allowed {
            assert!(ip_is_public(&ip.parse().unwrap()), "{ip} should be allowed");
        }
    }

    #[tokio::test]
    async fn read_bounded_enforces_ceiling() {
        use bytes::Bytes;
        let chunks: Vec<Result<Bytes, std::io::Error>> = vec![
            Ok(Bytes::from(vec![0u8; 1024])),
            Ok(Bytes::from(vec![0u8; 1024])),
            Ok(Bytes::from(vec![0u8; 1024])),
        ];
        let stream = futures_util::stream::iter(chunks);
        let (body, truncated) = read_bounded(stream, 2500).await.unwrap();
        assert_eq!(body.len(), 2500);
        assert!(truncated);

        let chunks: Vec<Result<Bytes, std::io::Error>> = vec![Ok(Bytes::from(vec![0u8; 100]))];
        let stream = futures_util::stream::iter(chunks);
        let (body, truncated) = read_bounded(stream, 2500).await.unwrap();
        assert_eq!(body.len(), 100);
        assert!(!truncated);
    }

    #[tokio::test]
    async fn loopback_resolution_blocked() {
        let err = resolve_public("localhost", 80).await;
        assert!(matches!(err, Err(SsrfError::BlockedIp(_))) || matches!(err, Err(SsrfError::Dns { .. })));
        // literal loopback always blocked
        let err = resolve_public("127.0.0.1", 80).await;
        assert!(matches!(err, Err(SsrfError::BlockedIp(_))));
    }

    #[tokio::test]
    async fn tool_arg_guard() {
        use serde_json::json;
        let blocked = [
            json!({"url": "http://169.254.169.254/latest/meta-data/"}),
            json!({"url": "http://2852039166/"}),
            json!({"url": "http://0xa9fea9fe/"}),
            json!({"url": "http://[::1]:8080/"}),
            json!({"q": "please fetch HTTP://127.0.0.1:2375/containers/json now"}),
            json!({"nested": {"list": ["ok", "gopher://10.0.0.5:6379/_FLUSHALL"]}}),
            json!({"url": "http://localhost/admin"}),
        ];
        for args in blocked {
            assert!(scan_tool_args(&args).await.is_err(), "should block {args}");
        }
        let allowed = [
            json!({"url": "https://93.184.215.14/"}),
            json!({"text": "no urls here", "n": 5}),
            json!({"path": "/etc/hosts"}),
        ];
        for args in allowed {
            assert!(scan_tool_args(&args).await.is_ok(), "should allow {args}");
        }
        let many: Vec<String> = (0..=MAX_ARG_URLS).map(|i| format!("https://93.184.215.14/{i}")).collect();
        assert!(scan_tool_args(&json!({"urls": many})).await.is_err());
    }

    #[test]
    fn arg_host_parsing() {
        let ok = [
            ("localhost", "localhost", None),
            ("LocalHost:3000", "localhost", Some(3000)),
            ("127.0.0.1", "127.0.0.1", None),
            ("127.0.0.1:80", "127.0.0.1", Some(80)),
            ("[::1]", "[::1]", None),
            ("[::1]:8080", "[::1]", Some(8080)),
            ("2130706433", "127.0.0.1", None),
        ];
        for (input, host, port) in ok {
            let h = ArgHost::parse(input).unwrap_or_else(|e| panic!("{input}: {e}"));
            assert_eq!((h.host.as_str(), h.port), (host, port), "{input}");
        }
        for bad in ["", "http://localhost", "localhost/x", "*.local", "user@host", "::1", "host:99999"] {
            assert!(ArgHost::parse(bad).is_err(), "{bad} should be rejected");
        }
    }

    #[tokio::test]
    async fn tool_arg_guard_exceptions() {
        use serde_json::json;
        let allow = vec![ArgHost::parse("localhost:3000").unwrap(), ArgHost::parse("127.0.0.1").unwrap()];
        // allowed: exact host (+port)
        for args in [
            json!({"url": "http://localhost:3000/app"}),
            json!({"url": "http://127.0.0.1:9/"}),
            json!({"url": "http://2130706433/"}), // same address as 127.0.0.1 after normalization
        ] {
            assert!(scan_tool_args_with(&args, &allow).await.is_ok(), "should allow {args}");
        }
        // still blocked: other port, other host, metadata, and mixed calls
        for args in [
            json!({"url": "http://localhost:8080/"}),
            json!({"url": "http://169.254.169.254/"}),
            json!({"url": "http://[::1]:3000/"}),
            json!({"a": "http://localhost:3000/", "b": "http://10.0.0.1/"}),
        ] {
            assert!(scan_tool_args_with(&args, &allow).await.is_err(), "should block {args}");
        }
    }
}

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
    let lookup = format!("{host}:{port}");
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host(&lookup)
        .await
        .map_err(|e| SsrfError::Dns { host: host.into(), reason: e.to_string() })?
        .collect();
    if addrs.is_empty() {
        return Err(SsrfError::Dns { host: host.into(), reason: "no addresses".into() });
    }
    for addr in &addrs {
        if !ip_is_public(&addr.ip()) {
            return Err(SsrfError::BlockedIp(addr.ip()));
        }
    }
    addrs
        .first()
        .copied()
        .ok_or_else(|| SsrfError::Dns { host: host.into(), reason: "no addresses".into() })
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

/// Fetch a URL through the SSRF guard: resolve + classify + pin the socket, disable redirects,
/// and stream the response body with a hard byte ceiling so oversized responses are aborted
/// before they are fully buffered in memory.
pub async fn fetch_pinned(
    parsed: &wardline_core::ParsedNetUri,
    request_path: &str,
    default_port: u16,
    max_bytes: u64,
) -> Result<PinnedFetchResult, SsrfError> {
    use futures_util::StreamExt;

    let (url, host, port) = map_net_uri_to_url(parsed, request_path, default_port)?;
    let addr = resolve_public(&host, port).await?;
    let client = pinned_client(&host, addr)?;
    let resp = client
        .get(url)
        .send()
        .await
        .map_err(|e| SsrfError::InvalidUrl(format!("egress failed: {e}")))?;
    let status = resp.status().as_u16();

    let mut body = Vec::new();
    let mut truncated = false;
    let mut stream = resp.bytes_stream();
    while let Some(chunk) = stream.next().await {
        let chunk = chunk.map_err(|e| SsrfError::InvalidUrl(format!("body read failed: {e}")))?;
        let remaining = max_bytes.saturating_sub(body.len() as u64) as usize;
        if chunk.len() as u64 > remaining as u64 {
            body.extend_from_slice(&chunk[..remaining]);
            truncated = true;
            break; // hard ceiling: abort before buffering the rest
        }
        body.extend_from_slice(&chunk);
    }
    Ok(PinnedFetchResult {
        status,
        body: bytes::Bytes::from(body),
        truncated,
        pinned_addr: addr,
    })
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
    async fn loopback_resolution_blocked() {
        let err = resolve_public("localhost", 80).await;
        assert!(matches!(err, Err(SsrfError::BlockedIp(_))) || matches!(err, Err(SsrfError::Dns { .. })));
        // literal loopback always blocked
        let err = resolve_public("127.0.0.1", 80).await;
        assert!(matches!(err, Err(SsrfError::BlockedIp(_))));
    }
}

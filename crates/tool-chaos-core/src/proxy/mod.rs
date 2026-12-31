//! Security-hardened MCP `stdio` and loopback-only HTTP+SSE interposing
//! cassette recorder, live fault-injection proxy, and offline `$0` replay engine
//! built on `std::net` and `std::process` with zero external HTTP or async runtime crates.

pub mod http;
pub mod sse;
pub mod stdio;

use crate::protocol::JsonRpcId;
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::net::{IpAddr, SocketAddr};
use thiserror::Error;

/// Maximum newline-delimited JSON-RPC frame size on `stdio` (`4 MiB`).
pub const MAX_STDIO_LINE_BYTES: usize = 4 * 1024 * 1024;
/// Maximum HTTP request/response header block size (`16 KiB`).
pub const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;
/// Maximum HTTP request/response body size, including decoded chunked bodies (`4 MiB`).
pub const MAX_HTTP_BODY_BYTES: usize = 4 * 1024 * 1024;
/// Maximum concurrent long-lived SSE event streams (isolated from POST workers).
pub const MAX_SSE_SESSIONS: usize = 64;
/// Maximum concurrent inbound HTTP request handler threads.
pub const MAX_CONCURRENT_HTTP_WORKERS: usize = 64;
/// Total per-request wall-clock deadline (seconds) defeating slowloris trickle attacks.
pub const TOTAL_HTTP_REQUEST_DEADLINE_SECS: u64 = 5;
/// Classic SSE keepalive comment heartbeat interval (seconds).
pub const SSE_HEARTBEAT_SECS: u64 = 15;
/// Classic SSE idle eviction timeout (seconds) when no messages are delivered.
pub const SSE_IDLE_TIMEOUT_SECS: u64 = 300;
/// Bounded per-session SSE message queue depth (`try_send`, never blocks POST handlers).
pub const SSE_CHANNEL_CAPACITY: usize = 128;
/// Maximum concurrent in-flight requests tracked per proxy instance (rejects beyond cap; never evicts).
pub const MAX_IN_FLIGHT_REQUESTS: usize = 1024;

/// Per-client correlation scope isolating JSON-RPC request IDs across concurrent sessions.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ClientScope {
    /// Single-client scope (used by `stdio` relays and sessionless Streamable HTTP `/mcp` clients).
    SingleClient,
    /// Legacy `/sse` + `/message?sessionId=<id>` client scope.
    SseSession(String),
    /// Streamable HTTP `/mcp` client scope keyed by the `Mcp-Session-Id` header.
    McpSession(String),
}

/// Error returned when [`InFlightCancelTracker::register_in_flight`] reaches
/// [`MAX_IN_FLIGHT_REQUESTS`] without evicting existing entries.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
#[error("maximum concurrent in-flight requests ({MAX_IN_FLIGHT_REQUESTS}) reached")]
pub struct InFlightLimitExceeded;

/// Unpoisonable MCP-compliant tracker for in-flight requests and client-originated cancellations.
///
/// Keyed by `(ClientScope, JsonRpcId)` so concurrent clients reusing numeric/string IDs never
/// interfere with one another. Cancellations for unknown IDs, completed IDs, or `initialize` are
/// ignored without modifying state, and reaching [`MAX_IN_FLIGHT_REQUESTS`] rejects new requests
/// without evicting active entries.
#[derive(Debug, Default, Clone)]
pub struct InFlightCancelTracker {
    in_flight_requests: HashMap<(ClientScope, JsonRpcId), String>,
    cancelled_in_flight: HashSet<(ClientScope, JsonRpcId)>,
}

impl InFlightCancelTracker {
    /// Creates an empty cancellation tracker.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers an in-flight client-originated request under `(scope, id)`.
    ///
    /// Returns `Err(InFlightLimitExceeded)` if [`MAX_IN_FLIGHT_REQUESTS`] active requests are
    /// already tracked; existing entries are never evicted.
    pub fn register_in_flight(
        &mut self,
        scope: ClientScope,
        id: JsonRpcId,
        method: impl Into<String>,
    ) -> Result<(), InFlightLimitExceeded> {
        let key = (scope, id);
        if !self.in_flight_requests.contains_key(&key)
            && self.in_flight_requests.len() >= MAX_IN_FLIGHT_REQUESTS
        {
            return Err(InFlightLimitExceeded);
        }
        self.in_flight_requests.insert(key, method.into());
        Ok(())
    }

    /// Records a client-originated `notifications/cancelled` for `(scope, request_id)`.
    ///
    /// Returns `true` iff `(scope, request_id)` is currently in flight and its method is not
    /// `"initialize"`. Unknown IDs, completed IDs, and `initialize` are ignored.
    pub fn handle_client_cancel(&mut self, scope: &ClientScope, request_id: &JsonRpcId) -> bool {
        let key = (scope.clone(), request_id.clone());
        match self.in_flight_requests.get(&key) {
            Some(method) if method != "initialize" => {
                self.cancelled_in_flight.insert(key);
                true
            }
            _ => false,
        }
    }

    /// Marks `(scope, id)` as completed and removes it from both maps.
    ///
    /// Returns `true` iff this request was cancelled while in flight.
    pub fn complete_request(&mut self, scope: &ClientScope, id: &JsonRpcId) -> bool {
        let key = (scope.clone(), id.clone());
        self.in_flight_requests.remove(&key);
        self.cancelled_in_flight.remove(&key)
    }

    /// Returns the number of currently tracked in-flight requests.
    #[must_use]
    pub fn in_flight_len(&self) -> usize {
        self.in_flight_requests.len()
    }

    /// Returns `true` iff `(scope, id)` is currently tracked as in flight.
    #[must_use]
    pub fn is_in_flight(&self, scope: &ClientScope, id: &JsonRpcId) -> bool {
        self.in_flight_requests
            .contains_key(&(scope.clone(), id.clone()))
    }

    /// Returns the number of currently tracked cancelled in-flight requests.
    #[must_use]
    pub fn cancelled_len(&self) -> usize {
        self.cancelled_in_flight.len()
    }
}

/// Errors returned by `stdio` and HTTP+SSE proxy operations.
#[derive(Debug, Error)]
pub enum ProxyError {
    /// Listen address is malformed or non-loopback.
    #[error("invalid bind address `{0}`: must be a loopback socket address (127.0.0.1:<port> or [::1]:<port>)")]
    InvalidBindAddress(String),
    /// Upstream URL failed scheme, CRLF, whitespace, or loopback SSRF validation.
    #[error("invalid upstream URL: {0}")]
    InvalidUpstreamUrl(String),
    /// Header name or value contains forbidden control characters (`\r`, `\n`, `\0`).
    #[error("invalid header value containing control characters")]
    InvalidHeaderValue,
    /// Incoming line/frame exceeded hard byte cap.
    #[error("frame exceeds maximum size limit ({0} bytes)")]
    FrameTooLarge(usize),
    /// Underlying I/O error.
    #[error("proxy I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON-RPC protocol error.
    #[error("protocol error: {0}")]
    Protocol(String),
    /// Upstream command could not be spawned or timed out.
    #[error("upstream command failed: {0}")]
    Upstream(String),
    /// Cassette load/save/validation error.
    #[error("cassette error: {0}")]
    Cassette(#[from] crate::cassette::CassetteError),
    /// Session failed one or more invariants under `--enforce-invariants`.
    #[error("chaos invariants violated ({0} violation(s))")]
    InvariantViolation(usize),
}

/// Parsed, validated upstream HTTP URL.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHttpUrl {
    /// Target host (`127.0.0.1`, `localhost`, `::1`, or remote host when explicitly allowed).
    pub host: String,
    /// Target TCP port.
    pub port: u16,
    /// Request path starting with `/` (e.g., `"/mcp"`).
    pub path: String,
}

impl ParsedHttpUrl {
    /// Formats the `Host` header value (`host:port`).
    #[must_use]
    pub fn host_header(&self) -> String {
        if self.host.contains(':') && !self.host.starts_with('[') {
            format!("[{}]:{}", self.host, self.port)
        } else {
            format!("{}:{}", self.host, self.port)
        }
    }

    /// Formats the TCP socket connect target string.
    #[must_use]
    pub fn socket_addr_str(&self) -> String {
        self.host_header()
    }
}

/// Validates that `addr` parses as a socket address on a loopback IP (`127.0.0.1` or `::1`).
pub fn validate_loopback_bind(addr: &str) -> Result<SocketAddr, ProxyError> {
    let parsed: SocketAddr = addr
        .parse()
        .map_err(|_| ProxyError::InvalidBindAddress(addr.to_string()))?;
    if !parsed.ip().is_loopback() {
        return Err(ProxyError::InvalidBindAddress(addr.to_string()));
    }
    Ok(parsed)
}

/// Validates an upstream HTTP URL: enforces `http://` scheme, rejects CRLF/control chars,
/// whitespace, and fragments (`#`), and restricts host to loopback (`127.0.0.1`, `localhost`, `::1`)
/// unless `allow_remote == true`.
pub fn validate_upstream_url(url: &str, allow_remote: bool) -> Result<ParsedHttpUrl, ProxyError> {
    if url.bytes().any(|b| b <= 0x20 || b == 0x7F) {
        return Err(ProxyError::InvalidUpstreamUrl(
            "URL contains forbidden whitespace or control characters".to_string(),
        ));
    }
    if url.contains('#') {
        return Err(ProxyError::InvalidUpstreamUrl(
            "URL fragments (`#`) are forbidden".to_string(),
        ));
    }
    let Some(rest) = url.strip_prefix("http://") else {
        return Err(ProxyError::InvalidUpstreamUrl(
            "only http:// upstream URLs are supported".to_string(),
        ));
    };
    if rest.is_empty() {
        return Err(ProxyError::InvalidUpstreamUrl("empty host".to_string()));
    }
    let (authority, path) = match rest.find('/') {
        Some(idx) => (&rest[..idx], &rest[idx..]),
        None => (rest, "/"),
    };
    if authority.contains('@') {
        return Err(ProxyError::InvalidUpstreamUrl(
            "embedded credentials in URL are forbidden".to_string(),
        ));
    }
    let (host, port) = parse_authority(authority)?;
    if host.is_empty() {
        return Err(ProxyError::InvalidUpstreamUrl("empty host".to_string()));
    }

    let is_loopback = is_loopback_host_str(&host);
    if !allow_remote && !is_loopback {
        return Err(ProxyError::InvalidUpstreamUrl(format!(
            "non-loopback upstream `{host}` rejected (pass --allow-remote-upstream to override)"
        )));
    }

    Ok(ParsedHttpUrl {
        host,
        port,
        path: path.to_string(),
    })
}

/// Validates that an HTTP `Host` header refers exclusively to a loopback host (DNS-rebinding defense).
#[must_use]
pub fn validate_loopback_host_header(host_header: &str) -> bool {
    let trimmed = host_header.trim();
    if trimmed.is_empty() || trimmed.contains('/') || trimmed.contains('@') {
        return false;
    }
    match parse_authority(trimmed) {
        Ok((host, _port)) => is_loopback_host_str(&host),
        Err(_) => false,
    }
}

/// Validates that an HTTP `Origin` header (when present) originates exclusively from a loopback host
/// per the MCP Streamable HTTP specification (browser CSRF defense).
#[must_use]
pub fn validate_loopback_origin_header(origin: &str) -> bool {
    let trimmed = origin.trim();
    let rest = if let Some(r) = trimmed.strip_prefix("http://") {
        r
    } else if let Some(r) = trimmed.strip_prefix("https://") {
        r
    } else {
        return false;
    };
    if rest.is_empty() || rest.contains('/') || rest.contains('@') || rest.contains('?') {
        return false;
    }
    match parse_authority(rest) {
        Ok((host, _port)) => is_loopback_host_str(&host),
        Err(_) => false,
    }
}

/// Validates that an HTTP `Content-Type` header carries exact media type `application/json`
/// (rejecting browser simple `text/plain` cross-origin POSTs).
#[must_use]
pub fn is_json_content_type(content_type: &str) -> bool {
    let media_type = content_type.split(';').next().unwrap_or("").trim();
    media_type.eq_ignore_ascii_case("application/json")
}

/// Generates a 128-bit cryptographically random hex SSE session identifier from OS entropy
/// (`/dev/urandom`), preventing cross-session prediction and event injection.
pub fn generate_random_session_id() -> Result<String, ProxyError> {
    let mut bytes = [0u8; 16];
    let mut urandom = std::fs::File::open("/dev/urandom")?;
    urandom.read_exact(&mut bytes)?;
    let mut hex = String::with_capacity(32);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

fn is_loopback_host_str(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn parse_authority(authority: &str) -> Result<(String, u16), ProxyError> {
    if let Some(bracketed) = authority.strip_prefix('[') {
        let Some(end) = bracketed.find(']') else {
            return Err(ProxyError::InvalidUpstreamUrl(
                "unclosed IPv6 bracket".to_string(),
            ));
        };
        let ip_part = &bracketed[..end];
        let after = &bracketed[end + 1..];
        let port = if after.is_empty() {
            80
        } else if let Some(p) = after.strip_prefix(':') {
            p.parse::<u16>()
                .map_err(|_| ProxyError::InvalidUpstreamUrl("invalid port".to_string()))?
        } else {
            return Err(ProxyError::InvalidUpstreamUrl(
                "malformed IPv6 authority".to_string(),
            ));
        };
        Ok((ip_part.to_string(), port))
    } else if let Some((h, p)) = authority.rsplit_once(':') {
        let port = p
            .parse::<u16>()
            .map_err(|_| ProxyError::InvalidUpstreamUrl("invalid port".to_string()))?;
        Ok((h.to_string(), port))
    } else {
        Ok((authority.to_string(), 80))
    }
}

/// Validates that an HTTP header value contains no CR, LF, or NUL bytes.
pub fn sanitize_header_value(val: &str) -> Result<String, ProxyError> {
    if val.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0) {
        return Err(ProxyError::InvalidHeaderValue);
    }
    Ok(val.to_string())
}

/// Strips literal `\r`/`\n` from an SSE field value so injected newlines cannot forge SSE frames.
#[must_use]
pub fn sanitize_sse_field(val: &str) -> String {
    val.chars()
        .filter(|&c| c != '\r' && c != '\n' && c != '\0')
        .collect()
}

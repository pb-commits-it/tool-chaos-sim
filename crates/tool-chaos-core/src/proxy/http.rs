//! Hardened `std::net` HTTP/1.1 parser & client (zero external HTTP or async runtime crates)
//! enforcing RFC 9112/9110 framing rules:
//! strict version & request-line parsing, obs-fold & whitespace-before-colon rejection,
//! duplicate/conflicting Transfer-Encoding & signed Content-Length rejection, strict CRLF
//! chunk framing, total per-request read deadlines, hop-by-hop header stripping, and
//! Streamable HTTP `text/event-stream` JSON-RPC extraction.

use crate::protocol::JsonRpcMessage;
use crate::proxy::{
    sanitize_header_value, ParsedHttpUrl, ProxyError, MAX_HTTP_BODY_BYTES, MAX_HTTP_HEADER_BYTES,
};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};
use thiserror::Error;

/// Hop-by-hop headers stripped before re-framing forwarded responses.
const HOP_BY_HOP_HEADERS: &[&str] = &[
    "connection",
    "keep-alive",
    "proxy-authenticate",
    "proxy-authorization",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
    "content-length",
];

/// Errors produced while parsing an HTTP/1.1 request or response.
#[derive(Debug, Error)]
pub enum HttpParseError {
    /// Request/response line or headers are malformed or violate RFC 9112 framing rules (HTTP 400).
    #[error("bad HTTP request: {0}")]
    BadRequest(String),
    /// Header block exceeded `MAX_HTTP_HEADER_BYTES` (HTTP 431).
    #[error("HTTP headers exceed maximum size")]
    HeadersTooLarge,
    /// Body exceeded `MAX_HTTP_BODY_BYTES` (HTTP 413).
    #[error("HTTP body exceeds maximum size")]
    PayloadTooLarge,
    /// Total per-request deadline elapsed (HTTP 408; defeats slowloris trickle attacks).
    #[error("HTTP request timed out")]
    Timeout,
    /// Underlying socket or stream I/O error.
    #[error("HTTP I/O error: {0}")]
    Io(#[from] std::io::Error),
}

/// Parsed HTTP/1.1 inbound request.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpRequest {
    /// HTTP method (`"GET"`, `"POST"`, etc.).
    pub method: String,
    /// Raw request target (path + optional `?query`).
    pub target: String,
    /// Path component before `?`.
    pub path: String,
    /// Query component after `?` (empty if absent).
    pub query: String,
    /// Lowercased header map.
    pub headers: BTreeMap<String, String>,
    /// Decoded request body bytes (`<= MAX_HTTP_BODY_BYTES`).
    pub body: Vec<u8>,
}

/// HTTP/1.1 response container.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpResponse {
    /// HTTP status code (`200`, `400`, `403`, `412`, `415`, `429`, `502`, `504`, etc.).
    pub status: u16,
    /// Status reason phrase.
    pub reason: String,
    /// Response headers (hop-by-hop headers are stripped on emission).
    pub headers: Vec<(String, String)>,
    /// Response body bytes.
    pub body: Vec<u8>,
}

impl HttpResponse {
    /// Builds a JSON HTTP response.
    #[must_use]
    pub fn json(status: u16, body: Vec<u8>, extra_headers: Vec<(String, String)>) -> Self {
        let mut headers = vec![("Content-Type".to_string(), "application/json".to_string())];
        headers.extend(extra_headers);
        Self {
            status,
            reason: status_reason(status).to_string(),
            headers,
            body,
        }
    }

    /// Builds a plain-text error response.
    #[must_use]
    pub fn text(status: u16, message: impl Into<String>) -> Self {
        Self {
            status,
            reason: status_reason(status).to_string(),
            headers: vec![(
                "Content-Type".to_string(),
                "text/plain; charset=utf-8".to_string(),
            )],
            body: message.into().into_bytes(),
        }
    }

    /// Returns a copy with all hop-by-hop framing headers stripped (`Transfer-Encoding`,
    /// `Content-Length`, `Connection`, etc.) so `write_http_response` emits clean framing.
    #[must_use]
    pub fn without_hop_by_hop_headers(mut self) -> Self {
        self.headers.retain(|(k, _)| {
            let low = k.to_ascii_lowercase();
            !HOP_BY_HOP_HEADERS.contains(&low.as_str())
        });
        self
    }

    /// Looks up a response header value case-insensitively.
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case(name))
            .map(|(_, v)| v.as_str())
    }
}

/// Standard HTTP reason phrase for common status codes.
#[must_use]
pub fn status_reason(status: u16) -> &'static str {
    match status {
        200 => "OK",
        202 => "Accepted",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        412 => "Precondition Failed",
        413 => "Payload Too Large",
        415 => "Unsupported Media Type",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        _ => "Internal Server Error",
    }
}

/// Wrapper enforcing a strict total wall-clock read deadline across all `read()` calls on a `TcpStream`.
struct DeadlineTcpReader<'a> {
    stream: &'a mut TcpStream,
    deadline: Instant,
}

impl Read for DeadlineTcpReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let now = Instant::now();
        if now >= self.deadline {
            return Err(std::io::Error::new(
                std::io::ErrorKind::TimedOut,
                "total HTTP request deadline exceeded",
            ));
        }
        let rem = self.deadline.saturating_duration_since(now);
        let _ = self.stream.set_read_timeout(Some(rem));
        self.stream.read(buf)
    }
}

/// Reads and strictly validates one HTTP/1.1 request from a `TcpStream` under a total wall-clock
/// deadline (`deadline`), defeating slowloris trickle connections.
pub fn read_http_request_with_deadline(
    stream: &mut TcpStream,
    deadline: Instant,
) -> Result<Option<HttpRequest>, HttpParseError> {
    let mut dl_reader = DeadlineTcpReader { stream, deadline };
    match read_http_request(&mut dl_reader) {
        Err(HttpParseError::Io(ref e))
            if matches!(
                e.kind(),
                std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
            ) =>
        {
            Err(HttpParseError::Timeout)
        }
        other => other,
    }
}

/// Reads and strictly validates one HTTP/1.1 request from any `Read` stream.
///
/// Returns `Ok(None)` on clean EOF before any header bytes arrive.
pub fn read_http_request<R: Read>(stream: &mut R) -> Result<Option<HttpRequest>, HttpParseError> {
    let mut reader = BufReader::new(stream);
    let Some(header_block) = read_header_block(&mut reader)? else {
        return Ok(None);
    };

    let mut lines = header_block.split("\r\n");
    let Some(req_line) = lines.next() else {
        return Err(HttpParseError::BadRequest("empty request line".to_string()));
    };

    // RFC 9112 §3: request-line = method SP request-target SP HTTP-version (strict single SP).
    if req_line.bytes().any(|b| b < 0x20 || b == 0x7F) {
        return Err(HttpParseError::BadRequest(
            "control character in request line".to_string(),
        ));
    }
    let parts: Vec<&str> = req_line.split(' ').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty()) {
        return Err(HttpParseError::BadRequest(
            "malformed HTTP request line (expected exact single-space tokens)".to_string(),
        ));
    }
    let (method, target, version) = (parts[0], parts[1], parts[2]);
    if !method.bytes().all(is_tchar) {
        return Err(HttpParseError::BadRequest(
            "invalid HTTP method token".to_string(),
        ));
    }
    if version != "HTTP/1.1" && version != "HTTP/1.0" {
        return Err(HttpParseError::BadRequest(format!(
            "unsupported HTTP version: {version}"
        )));
    }

    let headers = parse_headers(lines)?;
    let body = read_http_body(&mut reader, &headers)?;

    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p.to_string(), q.to_string()),
        None => (target.to_string(), String::new()),
    };

    Ok(Some(HttpRequest {
        method: method.to_string(),
        target: target.to_string(),
        path,
        query,
        headers,
        body,
    }))
}

/// Writes an HTTP/1.1 response with hop-by-hop headers stripped, CRLF-validated headers,
/// exact `Content-Length`, and explicit `Connection: close`.
pub fn write_http_response<W: Write>(
    stream: &mut W,
    resp: &HttpResponse,
) -> Result<(), ProxyError> {
    let reason = sanitize_header_value(&resp.reason)?;
    let mut head = format!("HTTP/1.1 {} {reason}\r\n", resp.status);
    for (k, v) in &resp.headers {
        let low = k.to_ascii_lowercase();
        if HOP_BY_HOP_HEADERS.contains(&low.as_str()) {
            continue;
        }
        let sk = sanitize_header_value(k)?;
        let sv = sanitize_header_value(v)?;
        head.push_str(&format!("{sk}: {sv}\r\n"));
    }
    head.push_str(&format!(
        "Content-Length: {}\r\nConnection: close\r\n\r\n",
        resp.body.len()
    ));
    stream.write_all(head.as_bytes())?;
    stream.write_all(&resp.body)?;
    stream.flush()?;
    Ok(())
}

/// Writes an HTTP/1.1 response with optional RFC 9112 `Transfer-Encoding: chunked`,
/// deterministic small-fragment TCP writes (`fragment_chunk_bytes`), and abrupt mid-stream
/// EOF cuts (`mid_stream_eof_percent` in `1..=99`).
pub fn write_http_response_streamed<W: Write>(
    stream: &mut W,
    resp: &HttpResponse,
    use_chunked: bool,
    fragment_chunk_bytes: Option<usize>,
    mid_stream_eof_percent: Option<u8>,
) -> Result<(), ProxyError> {
    let reason = sanitize_header_value(&resp.reason)?;
    let mut head = format!("HTTP/1.1 {} {reason}\r\n", resp.status);
    for (k, v) in &resp.headers {
        let low = k.to_ascii_lowercase();
        if HOP_BY_HOP_HEADERS.contains(&low.as_str()) {
            continue;
        }
        let sk = sanitize_header_value(k)?;
        let sv = sanitize_header_value(v)?;
        head.push_str(&format!("{sk}: {sv}\r\n"));
    }

    let clamped_pct = mid_stream_eof_percent.map(|p| p.clamp(1, 99));
    let cut_len = match clamped_pct {
        Some(pct) if resp.body.len() >= 2 => ((resp.body.len() * usize::from(pct)) / 100)
            .max(1)
            .min(resp.body.len() - 1),
        Some(_) => resp.body.len(),
        None => resp.body.len(),
    };
    let frag_size = fragment_chunk_bytes.map(|n| n.max(1));

    if use_chunked {
        head.push_str("Transfer-Encoding: chunked\r\nConnection: close\r\n\r\n");
        stream.write_all(head.as_bytes())?;
        stream.flush()?;

        let body_slice = &resp.body[..cut_len];
        let step = frag_size.unwrap_or_else(|| body_slice.len().max(1));
        for chunk in body_slice.chunks(step) {
            if chunk.is_empty() {
                continue;
            }
            let prefix = format!("{:x}\r\n", chunk.len());
            stream.write_all(prefix.as_bytes())?;
            stream.write_all(chunk)?;
            stream.write_all(b"\r\n")?;
            stream.flush()?;
        }
        if clamped_pct.is_none() {
            stream.write_all(b"0\r\n\r\n")?;
            stream.flush()?;
        }
    } else {
        // Advertise the full Content-Length so a mid-stream cut produces a genuine short body.
        head.push_str(&format!(
            "Content-Length: {}\r\nConnection: close\r\n\r\n",
            resp.body.len()
        ));
        stream.write_all(head.as_bytes())?;
        stream.flush()?;

        let body_slice = &resp.body[..cut_len];
        let step = frag_size.unwrap_or_else(|| body_slice.len().max(1));
        for chunk in body_slice.chunks(step) {
            stream.write_all(chunk)?;
            stream.flush()?;
        }
    }
    Ok(())
}

/// Sends an HTTP/1.1 JSON `POST` to a validated upstream URL and parses the bounded response
/// (supporting `Content-Length`, `Transfer-Encoding: chunked`, and `text/event-stream` responses).
pub fn http_client_post_json(
    upstream: &ParsedHttpUrl,
    body: &[u8],
    extra_headers: &[(&str, &str)],
) -> Result<HttpResponse, ProxyError> {
    let mut stream = TcpStream::connect(upstream.socket_addr_str())?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(10)));

    let host_hdr = sanitize_header_value(&upstream.host_header())?;
    let path_hdr = sanitize_header_value(&upstream.path)?;
    let mut req = format!(
        "POST {path_hdr} HTTP/1.1\r\nHost: {host_hdr}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        let sk = sanitize_header_value(k)?;
        let sv = sanitize_header_value(v)?;
        req.push_str(&format!("{sk}: {sv}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;

    read_http_response(&mut stream)
        .map(HttpResponse::without_hop_by_hop_headers)
        .map_err(|e| ProxyError::Protocol(e.to_string()))
}

/// Extracts a JSON-RPC 2.0 response from either an `application/json` or a Streamable HTTP
/// `text/event-stream` (`data: {...}`) response body.
#[must_use]
pub fn extract_jsonrpc_from_http_response(resp: &HttpResponse) -> Option<JsonRpcMessage> {
    let text = std::str::from_utf8(&resp.body).ok()?.trim();
    if text.is_empty() {
        return None;
    }
    if let Ok(msg) = JsonRpcMessage::parse_line(text) {
        return Some(msg);
    }
    // Parse SSE `text/event-stream` frames (`data:` lines, potentially multi-line per event)
    let is_sse = resp
        .header("content-type")
        .is_some_and(|ct| ct.to_ascii_lowercase().contains("text/event-stream"))
        || text.starts_with("event:")
        || text.starts_with("data:");
    if !is_sse {
        return None;
    }

    let mut data_lines: Vec<&str> = Vec::new();
    let mut last_response: Option<JsonRpcMessage> = None;
    for raw_line in text.lines().chain(std::iter::once("")) {
        let line = raw_line.trim_end_matches('\r');
        if line.is_empty() {
            if !data_lines.is_empty() {
                let joined = data_lines.join("\n");
                if let Ok(msg) = JsonRpcMessage::parse_line(joined.trim()) {
                    if matches!(msg, JsonRpcMessage::Response(_)) {
                        last_response = Some(msg);
                    }
                }
                data_lines.clear();
            }
            continue;
        }
        if let Some(payload) = line.strip_prefix("data:") {
            data_lines.push(payload.trim_start_matches(' '));
        }
    }
    last_response
}

/// Reads and validates an HTTP/1.1 response from `stream`.
pub fn read_http_response<R: Read>(stream: &mut R) -> Result<HttpResponse, HttpParseError> {
    let mut reader = BufReader::new(stream);
    let Some(header_block) = read_header_block(&mut reader)? else {
        return Err(HttpParseError::BadRequest(
            "unexpected EOF reading upstream HTTP response".to_string(),
        ));
    };
    let mut lines = header_block.split("\r\n");
    let Some(status_line) = lines.next() else {
        return Err(HttpParseError::BadRequest("empty status line".to_string()));
    };
    let mut parts = status_line.splitn(3, ' ');
    let (Some(ver), Some(code_str), reason) = (parts.next(), parts.next(), parts.next()) else {
        return Err(HttpParseError::BadRequest(
            "malformed HTTP status line".to_string(),
        ));
    };
    if ver != "HTTP/1.1" && ver != "HTTP/1.0" {
        return Err(HttpParseError::BadRequest(format!(
            "unsupported upstream HTTP version: {ver}"
        )));
    }
    if code_str.len() != 3 || !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(HttpParseError::BadRequest(
            "invalid HTTP status code (expected 3 digits)".to_string(),
        ));
    }
    let status = code_str
        .parse::<u16>()
        .ok()
        .filter(|&s| (100..=599).contains(&s))
        .ok_or_else(|| {
            HttpParseError::BadRequest("status code out of 100..=599 range".to_string())
        })?;

    let header_map = parse_headers(lines)?;
    let body = if header_map.contains_key("content-length")
        || header_map.contains_key("transfer-encoding")
    {
        read_http_body(&mut reader, &header_map)?
    } else {
        let mut out = Vec::new();
        reader
            .take((MAX_HTTP_BODY_BYTES as u64).saturating_add(1))
            .read_to_end(&mut out)?;
        if out.len() > MAX_HTTP_BODY_BYTES {
            return Err(HttpParseError::PayloadTooLarge);
        }
        out
    };

    let headers = header_map.into_iter().collect();
    Ok(HttpResponse {
        status,
        reason: reason.unwrap_or_else(|| status_reason(status)).to_string(),
        headers,
        body,
    })
}

fn read_header_block<R: BufRead>(reader: &mut R) -> Result<Option<String>, HttpParseError> {
    let mut raw = Vec::new();
    loop {
        let remaining = (MAX_HTTP_HEADER_BYTES + 1).saturating_sub(raw.len());
        if remaining == 0 {
            return Err(HttpParseError::HeadersTooLarge);
        }
        let mut line_buf = Vec::new();
        let n = reader
            .take(remaining as u64)
            .read_until(b'\n', &mut line_buf)?;
        if n == 0 {
            if raw.is_empty() {
                return Ok(None);
            }
            return Err(HttpParseError::BadRequest(
                "unexpected EOF inside HTTP headers".to_string(),
            ));
        }
        // Strict CRLF line endings inside HTTP headers (reject bare LF).
        if !line_buf.ends_with(b"\r\n") {
            return Err(HttpParseError::BadRequest(
                "bare LF in HTTP header block".to_string(),
            ));
        }
        raw.extend_from_slice(&line_buf);
        if raw.len() > MAX_HTTP_HEADER_BYTES {
            return Err(HttpParseError::HeadersTooLarge);
        }
        if raw.ends_with(b"\r\n\r\n") {
            raw.truncate(raw.len() - 4);
            let s = String::from_utf8(raw).map_err(|_| {
                HttpParseError::BadRequest("HTTP headers are not valid UTF-8".to_string())
            })?;
            return Ok(Some(s));
        }
    }
}

/// RFC 9110 §5.6.2 token character (`tchar`).
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric()
        || matches!(
            b,
            b'!' | b'#'
                | b'$'
                | b'%'
                | b'&'
                | b'\''
                | b'*'
                | b'+'
                | b'-'
                | b'.'
                | b'^'
                | b'_'
                | b'`'
                | b'|'
                | b'~'
        )
}

fn parse_headers<'a>(
    lines: impl Iterator<Item = &'a str>,
) -> Result<BTreeMap<String, String>, HttpParseError> {
    let mut headers = BTreeMap::new();
    for line in lines {
        if line.is_empty() {
            continue;
        }
        // RFC 9112 §5.2: reject obs-fold continuation lines (leading SP or HTAB).
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(HttpParseError::BadRequest(
                "obs-fold header continuation rejected".to_string(),
            ));
        }
        let Some((name, val)) = line.split_once(':') else {
            return Err(HttpParseError::BadRequest(format!(
                "malformed header line: {line}"
            )));
        };
        // RFC 9112 §5.1: no whitespace allowed between field-name and colon; strict tchar token.
        if name.is_empty() || !name.bytes().all(is_tchar) {
            return Err(HttpParseError::BadRequest(
                "invalid header field-name or whitespace before colon".to_string(),
            ));
        }
        let key = name.to_ascii_lowercase();
        let v = val.trim().to_string();
        if v.bytes().any(|b| b < 0x20 && b != b'\t' || b == 0x7F) {
            return Err(HttpParseError::BadRequest(
                "control character in header value".to_string(),
            ));
        }
        if key == "content-length" && headers.contains_key("content-length") {
            return Err(HttpParseError::BadRequest(
                "duplicate Content-Length header".to_string(),
            ));
        }
        if key == "transfer-encoding" && headers.contains_key("transfer-encoding") {
            return Err(HttpParseError::BadRequest(
                "duplicate Transfer-Encoding header".to_string(),
            ));
        }
        if key == "host" && headers.contains_key("host") {
            return Err(HttpParseError::BadRequest(
                "duplicate Host header".to_string(),
            ));
        }
        headers.insert(key, v);
    }
    Ok(headers)
}

fn read_http_body<R: BufRead>(
    reader: &mut R,
    headers: &BTreeMap<String, String>,
) -> Result<Vec<u8>, HttpParseError> {
    let has_cl = headers.contains_key("content-length");
    let te = headers.get("transfer-encoding").map(String::as_str);

    // Reject conflicting Content-Length + Transfer-Encoding (RFC 9112 smuggling defense).
    if has_cl && te.is_some() {
        return Err(HttpParseError::BadRequest(
            "conflicting Content-Length and Transfer-Encoding headers".to_string(),
        ));
    }

    if let Some(te_val) = te {
        if !te_val.eq_ignore_ascii_case("chunked") {
            return Err(HttpParseError::BadRequest(format!(
                "unsupported Transfer-Encoding: {te_val}"
            )));
        }
        return decode_chunked_body(reader);
    }

    if let Some(cl_str) = headers.get("content-length") {
        // Strict unsigned ASCII digits only (rejects `+N`, `-N`, leading/trailing junk).
        if cl_str.is_empty() || !cl_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(HttpParseError::BadRequest(
                "invalid Content-Length (must be unsigned decimal digits)".to_string(),
            ));
        }
        let cl = cl_str
            .parse::<usize>()
            .map_err(|_| HttpParseError::BadRequest("Content-Length overflow".to_string()))?;
        if cl > MAX_HTTP_BODY_BYTES {
            return Err(HttpParseError::PayloadTooLarge);
        }
        let mut body = vec![0u8; cl];
        reader.read_exact(&mut body)?;
        return Ok(body);
    }

    Ok(Vec::new())
}

fn decode_chunked_body<R: BufRead>(reader: &mut R) -> Result<Vec<u8>, HttpParseError> {
    let mut decoded = Vec::new();
    loop {
        let mut size_line = Vec::new();
        let n = reader.take(256).read_until(b'\n', &mut size_line)?;
        if n == 0 {
            return Err(HttpParseError::BadRequest(
                "unexpected EOF in chunk size line".to_string(),
            ));
        }
        // RFC 9112 §7.1: chunk-size line MUST end with CRLF (reject bare LF).
        if !size_line.ends_with(b"\r\n") {
            return Err(HttpParseError::BadRequest(
                "chunk-size line missing CRLF terminator".to_string(),
            ));
        }
        let line_str = std::str::from_utf8(&size_line[..size_line.len() - 2])
            .map_err(|_| HttpParseError::BadRequest("non-UTF8 chunk size".to_string()))?;
        let hex_part = line_str.split(';').next().unwrap_or("").trim();
        if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(HttpParseError::BadRequest(
                "invalid hex chunk size".to_string(),
            ));
        }
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| HttpParseError::BadRequest("chunk size overflow".to_string()))?;

        if chunk_len == 0 {
            // Drain optional trailer lines; MUST see terminating empty CRLF (reject mid-trailer EOF).
            let mut trailer_bytes = 0usize;
            loop {
                let mut tr = Vec::new();
                let tn = reader.take(1024).read_until(b'\n', &mut tr)?;
                if tn == 0 {
                    return Err(HttpParseError::BadRequest(
                        "unexpected EOF before chunked trailer terminator".to_string(),
                    ));
                }
                if !tr.ends_with(b"\r\n") {
                    return Err(HttpParseError::BadRequest(
                        "bare LF inside chunked trailer section".to_string(),
                    ));
                }
                trailer_bytes = trailer_bytes.saturating_add(tn);
                if tr == b"\r\n" {
                    break;
                }
                if trailer_bytes > MAX_HTTP_HEADER_BYTES {
                    return Err(HttpParseError::HeadersTooLarge);
                }
            }
            return Ok(decoded);
        }

        if decoded.len().saturating_add(chunk_len) > MAX_HTTP_BODY_BYTES {
            return Err(HttpParseError::PayloadTooLarge);
        }
        let start = decoded.len();
        decoded.resize(start + chunk_len, 0);
        reader.read_exact(&mut decoded[start..])?;

        let mut crlf = [0u8; 2];
        reader.read_exact(&mut crlf)?;
        if &crlf != b"\r\n" {
            return Err(HttpParseError::BadRequest(
                "missing CRLF after chunk payload".to_string(),
            ));
        }
    }
}

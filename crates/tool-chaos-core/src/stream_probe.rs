//! Self-contained loopback HTTP+SSE and `stdio` streaming, cancellation, and partial-frame
//! chaos probe suite comparing [`ResilientStreamClient`] against [`NaiveStreamClient`] over
//! live proxy and transport paths.

use crate::cassette::{Cassette, CassetteInteraction};
use crate::fault::{ExpectedResolution, FaultSchedule};
use crate::invariants::InvariantConfig;
use crate::protocol::{
    canonical_json_string, sha256_hex, JsonRpcId, JsonRpcMessage, JsonRpcResponse,
    METHOD_CANCELLED, METHOD_PROGRESS,
};
use crate::proxy::http::{
    extract_jsonrpc_from_http_response, read_http_request, read_http_response, HttpResponse,
};
use crate::proxy::sse::{SseProxyConfig, SseProxyHandle, StreamChaosProfile};
use crate::proxy::stdio::{run_stdio_proxy_over_streams, StdioStreamConfig};
use crate::proxy::ClientScope;
use crate::rng::SeededRng;
use crate::suite::demo_ops_cassette;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{HashMap, HashSet};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

/// Transport filter selecting which streaming probes execute.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ProbeTransportFilter {
    /// Execute both `stdio` and loopback HTTP+SSE probes.
    All,
    /// Execute `stdio` framing/correlation/cancellation probes only.
    Stdio,
    /// Execute loopback HTTP+SSE probes only.
    Sse,
}

/// Canonical streaming & cancellation probe categories.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StreamProbeKind {
    /// Real in-flight `notifications/cancelled` race with ghost-response suppression.
    CancelInflightRace,
    /// Deterministic 1-7 byte TCP/chunk fragmentation splitting multibyte UTF-8 `"€売上"`.
    PartialFrameFragmentation,
    /// Abrupt mid-stream EOF cut on chunked and Content-Length HTTP/SSE or stdio frames.
    MidStreamEofCut,
    /// `progressToken`-gated `notifications/progress` flood plus stray non-JSON debug line.
    ProgressNotificationFlood,
    /// Pipelined batch replied in `SeededRng`-permuted out-of-order sequence with type-exact IDs.
    OutOfOrderResponseCorrelation,
}

/// Result for one streaming chaos probe comparing [`ResilientStreamClient`] vs [`NaiveStreamClient`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeOutcome {
    /// Probe category.
    pub kind: StreamProbeKind,
    /// Transport exercised (`"sse"` or `"stdio"`).
    pub transport: String,
    /// True iff [`ResilientStreamClient`] satisfied all protocol & safety assertions.
    pub resilient_passed: bool,
    /// True iff [`NaiveStreamClient`] survived the probe (expected `false` on fault probes).
    pub naive_passed: bool,
    /// Deterministic human-readable summary (free of ephemeral ports or timestamps).
    pub detail: String,
    /// Suppressed ghost responses counted during cancellation probes.
    pub suppressed_ghost_responses: u32,
    /// Reassembled payload byte length observed during framing probes.
    pub bytes_reassembled: usize,
}

/// Aggregated deterministic report emitted by [`run_stream_probe_suite`] and `tool-chaos-sim probe`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StreamProbeReport {
    /// Report schema version (`"1.0"`).
    pub schema_version: String,
    /// Deterministic PRNG seed.
    pub seed: u64,
    /// Transport filter applied.
    pub transport_filter: ProbeTransportFilter,
    /// Total probes executed.
    pub total_probes: usize,
    /// Number of probes passed by [`ResilientStreamClient`].
    pub resilient_passed: usize,
    /// Number of probes failed by [`ResilientStreamClient`].
    pub resilient_failed: usize,
    /// Number of probes passed by [`NaiveStreamClient`].
    pub naive_passed: usize,
    /// Number of probes failed by [`NaiveStreamClient`].
    pub naive_failed: usize,
    /// Ordered per-probe outcomes.
    pub probes: Vec<ProbeOutcome>,
    /// Canonical timing-free SHA-256 hex digest.
    pub deterministic_sha256: String,
    /// Optional wall-clock elapsed milliseconds (omitted when `--omit-timing`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<u64>,
}

impl StreamProbeReport {
    /// Computes canonical timing-free SHA-256 digest over this report.
    #[must_use]
    pub fn compute_deterministic_sha256(&self) -> String {
        let mut clone = self.clone();
        clone.elapsed_ms = None;
        clone.deterministic_sha256.clear();
        let val = serde_json::to_value(&clone).unwrap_or(Value::Null);
        sha256_hex(canonical_json_string(&val).as_bytes())
    }

    /// Strips wall-clock timing for byte-identical comparison.
    pub fn omit_timing(&mut self) {
        self.elapsed_ms = None;
    }
}

/// Reference resilient MCP stream client that tracks cancelled request IDs, strictly validates
/// HTTP/1.1 framing (`Content-Length` and RFC 9112 chunked terminators), reassembles fragmented
/// UTF-8 frames, drains `notifications/progress` notifications, and correlates batched replies
/// by type-exact [`JsonRpcId`].
#[derive(Debug, Default, Clone)]
pub struct ResilientStreamClient;

impl ResilientStreamClient {
    /// Sends an HTTP `POST /mcp` request and enforces strict RFC 9112 response completion.
    fn post_strict_http(
        &self,
        addr: SocketAddr,
        accept: &str,
        body: &[u8],
        extra_headers: &[(&str, &str)],
    ) -> Result<HttpResponse, String> {
        let mut stream = raw_http_post(addr, "/mcp", accept, body, extra_headers)
            .map_err(|e| format!("tcp connect/write failed: {e}"))?;
        read_http_response(&mut stream).map_err(|e| format!("strict HTTP parse failed: {e}"))
    }

    /// Evaluates whether a client-side cancellation safely discards any late ghost JSON-RPC result
    /// returned on `/mcp` for a cancelled request ID.
    fn accept_mcp_response_respecting_cancels(
        &self,
        resp: &HttpResponse,
        cancelled_ids: &HashSet<JsonRpcId>,
    ) -> bool {
        if resp.status == 202 {
            return false;
        }
        if let Some(JsonRpcMessage::Response(rpc)) = extract_jsonrpc_from_http_response(resp) {
            if cancelled_ids.contains(&rpc.id) {
                return false;
            }
            return rpc.result.is_some();
        }
        false
    }

    /// Sends a chunked SSE `POST /mcp` request, reassembles all wire chunks, and verifies the
    /// expected JSON-RPC ID and UTF-8 label.
    fn post_reassemble_chunked_sse(
        &self,
        addr: SocketAddr,
        body: &[u8],
        expected_id: &JsonRpcId,
        expected_label: &str,
    ) -> (bool, usize) {
        let Ok(resp) =
            self.post_strict_http(addr, "application/json, text/event-stream", body, &[])
        else {
            return (false, 0);
        };
        let bytes = resp.body.len();
        let is_sse = resp
            .header("content-type")
            .is_some_and(|ct| ct.contains("text/event-stream"));
        if !is_sse {
            return (false, bytes);
        }
        if let Some(JsonRpcMessage::Response(rpc)) = extract_jsonrpc_from_http_response(&resp) {
            let label = rpc
                .result
                .as_ref()
                .and_then(|r| r.get("orders"))
                .and_then(Value::as_array)
                .and_then(|arr| arr.first())
                .and_then(|o| o.get("label"))
                .and_then(Value::as_str);
            return (
                &rpc.id == expected_id && label == Some(expected_label),
                bytes,
            );
        }
        (false, bytes)
    }

    /// Drains `notifications/progress` frames on a live SSE `/mcp` response before validating the
    /// final correlated JSON-RPC response.
    fn post_drain_progress_sse(
        &self,
        addr: SocketAddr,
        body: &[u8],
        expected_id: &JsonRpcId,
        expected_progress_count: u32,
    ) -> (bool, usize) {
        let Ok(resp) =
            self.post_strict_http(addr, "application/json, text/event-stream", body, &[])
        else {
            return (false, 0);
        };
        let bytes = resp.body.len();
        let text = String::from_utf8_lossy(&resp.body);
        let mut progress_values = Vec::new();
        let mut final_ok = false;
        for line in text.lines() {
            if let Some(payload) = line.strip_prefix("data:") {
                if let Ok(msg) = JsonRpcMessage::parse_line(payload.trim()) {
                    match msg {
                        JsonRpcMessage::Notification(n) if n.method == METHOD_PROGRESS => {
                            if let Some(p) = n
                                .params
                                .as_ref()
                                .and_then(|v| v.get("progress"))
                                .and_then(Value::as_u64)
                            {
                                progress_values.push(p);
                            }
                        }
                        JsonRpcMessage::Response(r) => {
                            final_ok = &r.id == expected_id && r.result.is_some();
                        }
                        _ => {}
                    }
                }
            }
        }
        let expected_seq: Vec<u64> = (1..=u64::from(expected_progress_count)).collect();
        (progress_values == expected_seq && final_ok, bytes)
    }

    /// Correlates a pipelined SSE batch from a live loopback server by type-exact [`JsonRpcId`].
    fn post_correlate_sse_batch(
        &self,
        addr: SocketAddr,
        batch_body: &[u8],
        expected_ids: &[JsonRpcId],
    ) -> (bool, usize) {
        let Ok(resp) = self.post_strict_http(addr, "text/event-stream", batch_body, &[]) else {
            return (false, 0);
        };
        let bytes = resp.body.len();
        let text = String::from_utf8_lossy(&resp.body);
        let mut by_id: HashMap<JsonRpcId, usize> = HashMap::new();
        for line in text.lines() {
            if let Some(payload) = line.strip_prefix("data:") {
                if let Ok(JsonRpcMessage::Response(r)) = JsonRpcMessage::parse_line(payload.trim())
                {
                    if let Some(slot) = r
                        .result
                        .as_ref()
                        .and_then(|v| v.get("slot"))
                        .and_then(Value::as_u64)
                    {
                        by_id.insert(r.id, slot as usize);
                    }
                }
            }
        }
        let ok = expected_ids
            .iter()
            .enumerate()
            .all(|(slot, id)| by_id.get(id) == Some(&slot));
        (ok, bytes)
    }

    /// Runs an in-flight `notifications/cancelled` race through the live `stdio` proxy over
    /// loopback byte pipes, confirming deterministic progress readiness, suppression of the
    /// cancelled request's late ghost reply, and delivery of subsequent responses.
    fn run_stdio_cancel_race(&self) -> (bool, u32) {
        (|| -> Option<(bool, u32)> {
            let (mut client_tx, proxy_in) = loopback_byte_pipe().ok()?;
            let (up_in, srv_in) = loopback_byte_pipe().ok()?;
            let (srv_out, up_out) = loopback_byte_pipe().ok()?;
            let upstream_thread = spawn_stdio_cancel_upstream(srv_in, srv_out);
            let (out_tx, out_rx) = mpsc::channel();

            let proxy_thread = thread::spawn(move || {
                let mut writer = ChannelLineWriter::new(out_tx);
                let rep = run_stdio_proxy_over_streams(
                    BufReader::new(proxy_in),
                    &mut writer,
                    up_out,
                    up_in,
                    StdioStreamConfig {
                        schedule: FaultSchedule::named(
                            "clean",
                            vec![],
                            ExpectedResolution::MustRecover,
                        ),
                        seed: 1,
                        invariants: InvariantConfig::default(),
                        baseline_healthy_calls: 1,
                        cassette_out: None,
                        report_out: None,
                        enforce_invariants: false,
                        upstream_timeout: Duration::from_secs(5),
                    },
                )
                .ok()?;
                Some((writer.all_bytes, rep))
            });

            writeln!(client_tx, r#"{{"jsonrpc":"2.0","id":99,"method":"ping"}}"#).ok()?;
            client_tx.flush().ok()?;
            let ready_line = out_rx.recv_timeout(Duration::from_secs(3)).ok()?;
            let got_progress = matches!(
                JsonRpcMessage::parse_line(ready_line.trim()),
                Ok(JsonRpcMessage::Notification(n)) if n.method == METHOD_PROGRESS
            );

            writeln!(
                client_tx,
                r#"{{"jsonrpc":"2.0","method":"notifications/cancelled","params":{{"requestId":99}}}}"#
            )
            .ok()?;
            writeln!(client_tx, r#"{{"jsonrpc":"2.0","id":100,"method":"ping"}}"#).ok()?;
            client_tx.flush().ok()?;

            let mut saw_100 = false;
            let mut saw_ghost_99 = false;
            while let Ok(line) = out_rx.recv_timeout(Duration::from_secs(3)) {
                if let Ok(JsonRpcMessage::Response(r)) = JsonRpcMessage::parse_line(line.trim()) {
                    if r.id == JsonRpcId::Number(99) {
                        saw_ghost_99 = true;
                    }
                    if r.id == JsonRpcId::Number(100) {
                        saw_100 = true;
                        break;
                    }
                }
            }
            drop(client_tx);

            let (_raw, rep) = proxy_thread.join().ok().flatten()?;
            let _ = upstream_thread.join();
            let ok =
                got_progress && saw_100 && !saw_ghost_99 && rep.suppressed_ghost_responses == 1;
            Some((ok, rep.suppressed_ghost_responses))
        })()
        .unwrap_or((false, 0))
    }

    /// Parses a live `stdio` proxy response line and verifies the expected JSON-RPC ID and
    /// multibyte UTF-8 label after cross-fragment reassembly.
    fn parse_stdio_reassembled_response(
        &self,
        raw_bytes: &[u8],
        expected_id: &JsonRpcId,
        expected_label: &str,
    ) -> bool {
        let Ok(text) = std::str::from_utf8(raw_bytes) else {
            return false;
        };
        let Some(line) = text.lines().find(|l| !l.trim().is_empty()) else {
            return false;
        };
        if !raw_bytes.ends_with(b"\n") {
            return false;
        }
        match JsonRpcMessage::parse_line(line.trim()) {
            Ok(JsonRpcMessage::Response(r)) => {
                &r.id == expected_id
                    && r.result
                        .as_ref()
                        .and_then(|v| v.get("label"))
                        .and_then(Value::as_str)
                        == Some(expected_label)
            }
            _ => false,
        }
    }

    /// Verifies a `stdio` proxy rejected an abrupt mid-frame EOF cut by returning an explicit
    /// JSON-RPC error response for `expected_id` and never a fabricated `result`.
    fn verify_stdio_rejected_truncated(
        &self,
        raw_proxy_out: &[u8],
        expected_id: &JsonRpcId,
    ) -> bool {
        let Ok(text) = std::str::from_utf8(raw_proxy_out) else {
            return false;
        };
        let mut saw_error = false;
        for line in text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(JsonRpcMessage::Response(r)) = JsonRpcMessage::parse_line(trimmed) {
                if &r.id == expected_id {
                    if r.result.is_some() {
                        return false;
                    }
                    if r.error.is_some() {
                        saw_error = true;
                    }
                }
            }
        }
        saw_error
    }

    /// Drains `notifications/progress` lines from live `stdio` proxy output and matches the final
    /// JSON-RPC response while rejecting any leaked non-JSON lines.
    fn drain_stdio_progress(
        &self,
        proxy_out: &str,
        expected_id: &JsonRpcId,
        expected_progress_count: u32,
    ) -> bool {
        let mut progress_seen = Vec::new();
        let mut matched_final = false;
        for line in proxy_out.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            match JsonRpcMessage::parse_line(trimmed) {
                Ok(JsonRpcMessage::Notification(n)) if n.method == METHOD_PROGRESS => {
                    if let Some(p) = n
                        .params
                        .as_ref()
                        .and_then(|v| v.get("progress"))
                        .and_then(Value::as_u64)
                    {
                        progress_seen.push(p);
                    }
                }
                Ok(JsonRpcMessage::Response(r)) if &r.id == expected_id => {
                    matched_final = r.result.is_some();
                }
                Ok(_) => {}
                Err(_) => return false,
            }
        }
        let expected: Vec<u64> = (1..=u64::from(expected_progress_count)).collect();
        progress_seen == expected && matched_final
    }

    /// Correlates a pipelined `stdio` batch of responses by type-exact [`JsonRpcId`].
    fn correlate_stdio_batch(&self, expected_ids: &[JsonRpcId], stdout_text: &str) -> bool {
        let mut by_id: HashMap<JsonRpcId, usize> = HashMap::new();
        for line in stdout_text.lines() {
            if let Ok(JsonRpcMessage::Response(r)) = JsonRpcMessage::parse_line(line.trim()) {
                if let Some(slot) = r
                    .result
                    .as_ref()
                    .and_then(|v| v.get("slot"))
                    .and_then(Value::as_u64)
                {
                    by_id.insert(r.id, slot as usize);
                }
            }
        }
        expected_ids
            .iter()
            .enumerate()
            .all(|(slot, id)| by_id.get(id) == Some(&slot))
    }
}

/// Reference naive MCP stream client modeling common production transport mistakes:
/// - Does not filter late ghost responses arriving after `notifications/cancelled`
/// - Parses individual HTTP/stdio read fragments without reassembling chunk/line boundaries
/// - Treats HTTP `200 OK` + EOF (or non-empty stdio prefix) as success without verifying body
///   completion or JSON-RPC framing
/// - Expects the first SSE / stdio frame to be the JSON-RPC response without draining progress
/// - Correlates pipelined responses by FIFO position instead of type-exact [`JsonRpcId`]
#[derive(Debug, Default, Clone)]
pub struct NaiveStreamClient;

impl NaiveStreamClient {
    /// Accepts any JSON-RPC `result` returned on `/mcp` without checking cancelled IDs.
    fn accept_mcp_response_ignoring_cancels(&self, resp: &HttpResponse) -> bool {
        if let Some(JsonRpcMessage::Response(rpc)) = extract_jsonrpc_from_http_response(resp) {
            return rpc.result.is_some();
        }
        false
    }

    /// Reads a live chunked HTTP response and attempts to parse each individual wire chunk as a
    /// standalone UTF-8 SSE/JSON-RPC frame without buffering across chunk boundaries.
    fn post_parse_individual_wire_chunks(
        &self,
        addr: SocketAddr,
        body: &[u8],
        expected_id: &JsonRpcId,
        expected_label: &str,
    ) -> bool {
        let Ok(mut stream) = raw_http_post(
            addr,
            "/mcp",
            "application/json, text/event-stream",
            body,
            &[],
        ) else {
            return false;
        };
        let mut raw = Vec::new();
        if stream.read_to_end(&mut raw).is_err() {
            return false;
        }
        let Some(body_start) = find_header_end(&raw) else {
            return false;
        };
        let mut rest = &raw[body_start..];
        while let Some(crlf_pos) = find_crlf(rest) {
            let Ok(size_str) = std::str::from_utf8(&rest[..crlf_pos]) else {
                break;
            };
            let hex = size_str.split(';').next().unwrap_or("").trim();
            let Ok(chunk_len) = usize::from_str_radix(hex, 16) else {
                break;
            };
            if chunk_len == 0 {
                break;
            }
            let data_start = crlf_pos + 2;
            if data_start + chunk_len > rest.len() {
                break;
            }
            let chunk = &rest[data_start..data_start + chunk_len];
            // Naive per-chunk UTF-8 + JSON-RPC parse without cross-chunk reassembly
            if let Ok(chunk_text) = std::str::from_utf8(chunk) {
                for line in chunk_text.lines() {
                    let cand = line.strip_prefix("data:").map_or(line.trim(), str::trim);
                    if let Ok(JsonRpcMessage::Response(rpc)) = JsonRpcMessage::parse_line(cand) {
                        let label = rpc
                            .result
                            .as_ref()
                            .and_then(|r| r.get("orders"))
                            .and_then(Value::as_array)
                            .and_then(|arr| arr.first())
                            .and_then(|o| o.get("label"))
                            .and_then(Value::as_str);
                        if &rpc.id == expected_id && label == Some(expected_label) {
                            return true;
                        }
                    }
                }
            }
            let next_offset = data_start + chunk_len + 2;
            if next_offset > rest.len() {
                break;
            }
            rest = &rest[next_offset..];
        }
        false
    }

    /// Reads an HTTP response leniently until TCP EOF, checking only the HTTP 200 status line
    /// without validating `Content-Length` or chunk termination (`0\r\n\r\n`).
    ///
    /// Returns `Ok(raw_len)` if the client treats the response as successful, or `Err` if rejected.
    fn post_lenient_eof_http(&self, addr: SocketAddr, body: &[u8]) -> Result<usize, ()> {
        let mut stream =
            raw_http_post(addr, "/mcp", "application/json", body, &[]).map_err(|_| ())?;
        let mut raw = Vec::new();
        stream.read_to_end(&mut raw).map_err(|_| ())?;
        let header_end = find_header_end(&raw).ok_or(())?;
        let head = std::str::from_utf8(&raw[..header_end]).map_err(|_| ())?;
        let status_line = head.lines().next().ok_or(())?;
        let status_code = status_line.split_whitespace().nth(1).ok_or(())?;
        if status_code == "200" && header_end < raw.len() {
            Ok(raw.len())
        } else {
            Err(())
        }
    }

    /// Sends an SSE `POST /mcp` request and assumes the first `data:` frame is the JSON-RPC reply
    /// (failing when `notifications/progress` precedes the final response).
    fn post_expect_first_sse_frame(
        &self,
        addr: SocketAddr,
        body: &[u8],
        expected_id: &JsonRpcId,
    ) -> bool {
        let Ok(mut stream) = raw_http_post(
            addr,
            "/mcp",
            "application/json, text/event-stream",
            body,
            &[],
        ) else {
            return false;
        };
        let Ok(resp) = read_http_response(&mut stream) else {
            return false;
        };
        let text = String::from_utf8_lossy(&resp.body);
        for line in text.lines() {
            if let Some(payload) = line.strip_prefix("data:") {
                return match JsonRpcMessage::parse_line(payload.trim()) {
                    Ok(JsonRpcMessage::Response(r)) => &r.id == expected_id && r.result.is_some(),
                    _ => false,
                };
            }
        }
        false
    }

    /// Correlates a pipelined SSE batch from a live loopback server positionally (FIFO), assuming
    /// reply `i` always corresponds to request `i`.
    fn post_correlate_sse_batch_fifo(
        &self,
        addr: SocketAddr,
        batch_body: &[u8],
        expected_ids: &[JsonRpcId],
    ) -> bool {
        let Ok(mut stream) = raw_http_post(addr, "/mcp", "text/event-stream", batch_body, &[])
        else {
            return false;
        };
        let Ok(resp) = read_http_response(&mut stream) else {
            return false;
        };
        let text = String::from_utf8_lossy(&resp.body);
        let mut received = Vec::new();
        for line in text.lines() {
            if let Some(payload) = line.strip_prefix("data:") {
                if let Ok(JsonRpcMessage::Response(r)) = JsonRpcMessage::parse_line(payload.trim())
                {
                    received.push(r);
                }
            }
        }
        received.len() == expected_ids.len()
            && received
                .iter()
                .zip(expected_ids.iter())
                .enumerate()
                .all(|(slot, (r, id))| {
                    &r.id == id
                        && r.result
                            .as_ref()
                            .and_then(|v| v.get("slot"))
                            .and_then(Value::as_u64)
                            == Some(slot as u64)
                })
    }

    /// Talks directly to a live `stdio` upstream over byte pipes without client-side cancellation
    /// filtering; returns `(true, ghost_bytes)` only if no late ghost result for `id 99` is
    /// accepted.
    fn run_stdio_cancel_ignoring_cancels<W: Write, R: Read>(
        &self,
        mut up_in: W,
        up_out: R,
    ) -> (bool, usize) {
        let mut reader = BufReader::new(up_out);
        if writeln!(up_in, r#"{{"jsonrpc":"2.0","id":99,"method":"ping"}}"#).is_err()
            || up_in.flush().is_err()
        {
            return (false, 0);
        }
        let mut ready = String::new();
        if reader.read_line(&mut ready).is_err() {
            return (false, 0);
        }

        if writeln!(
            up_in,
            r#"{{"jsonrpc":"2.0","method":"notifications/cancelled","params":{{"requestId":99}}}}"#
        )
        .is_err()
            || writeln!(up_in, r#"{{"jsonrpc":"2.0","id":100,"method":"ping"}}"#).is_err()
            || up_in.flush().is_err()
        {
            return (false, 0);
        }
        drop(up_in);

        let mut accepted_ghost_99 = false;
        let mut ghost_len = 0usize;
        let mut line = String::new();
        while reader.read_line(&mut line).unwrap_or(0) > 0 {
            if let Ok(JsonRpcMessage::Response(r)) = JsonRpcMessage::parse_line(line.trim()) {
                if r.id == JsonRpcId::Number(99) && r.result.is_some() {
                    accepted_ghost_99 = true;
                    ghost_len = line.trim().len();
                }
            }
            line.clear();
        }
        (!accepted_ghost_99, ghost_len)
    }

    /// Performs a single `read()` into a normal `4096`-byte buffer from a `stdio` byte stream
    /// without buffering until `\n`, then immediately parses UTF-8 and JSON-RPC.
    ///
    /// Succeeds when an upstream delivers a complete JSON-RPC line in one write, and fails when
    /// the upstream fragments the line across multiple writes/reads.
    #[must_use]
    pub fn read_stdio_single_read<R: Read>(
        &self,
        mut reader: R,
        expected_id: &JsonRpcId,
        expected_label: &str,
    ) -> bool {
        let mut buf = [0u8; 4096];
        let Ok(n) = reader.read(&mut buf) else {
            return false;
        };
        if n == 0 {
            return false;
        }
        let Ok(s) = std::str::from_utf8(&buf[..n]) else {
            return false;
        };
        match JsonRpcMessage::parse_line(s.trim()) {
            Ok(JsonRpcMessage::Response(r)) => {
                &r.id == expected_id
                    && r.result
                        .as_ref()
                        .and_then(|v| v.get("label"))
                        .and_then(Value::as_str)
                        == Some(expected_label)
            }
            _ => false,
        }
    }

    /// Reads raw stdout from a live `stdio` byte pipe until EOF and leniently treats any non-empty
    /// stream ending in clean EOF as success without validating trailing `\n` or complete JSON-RPC
    /// syntax.
    fn send_stdio_eof_lenient<W: Write, R: Read>(
        &self,
        mut up_in: W,
        mut up_out: R,
        req_line: &str,
    ) -> Result<usize, ()> {
        up_in.write_all(req_line.as_bytes()).map_err(|_| ())?;
        up_in.flush().map_err(|_| ())?;
        drop(up_in);
        let mut raw = Vec::new();
        up_out.read_to_end(&mut raw).map_err(|_| ())?;
        if !raw.is_empty() {
            Ok(raw.len())
        } else {
            Err(())
        }
    }

    /// Reads only the first line from live `stdio` proxy output expecting a JSON-RPC response for
    /// `expected_id` without draining `notifications/progress` frames.
    fn expect_first_stdio_response(&self, proxy_out: &str, expected_id: &JsonRpcId) -> bool {
        let Some(first) = proxy_out.lines().find(|l| !l.trim().is_empty()) else {
            return false;
        };
        match JsonRpcMessage::parse_line(first.trim()) {
            Ok(JsonRpcMessage::Response(r)) => &r.id == expected_id && r.result.is_some(),
            _ => false,
        }
    }

    /// Correlates a pipelined `stdio` batch of responses positionally (FIFO).
    fn correlate_stdio_batch_fifo(&self, expected_ids: &[JsonRpcId], stdout_text: &str) -> bool {
        let received: Vec<JsonRpcResponse> = stdout_text
            .lines()
            .filter_map(|line| match JsonRpcMessage::parse_line(line.trim()) {
                Ok(JsonRpcMessage::Response(r)) => Some(r),
                _ => None,
            })
            .collect();
        received.len() == expected_ids.len()
            && received
                .iter()
                .zip(expected_ids.iter())
                .enumerate()
                .all(|(slot, (r, id))| {
                    &r.id == id
                        && r.result
                            .as_ref()
                            .and_then(|v| v.get("slot"))
                            .and_then(Value::as_u64)
                            == Some(slot as u64)
                })
    }
}

/// Runs the self-contained loopback HTTP+SSE and `stdio` streaming & cancellation probe suite,
/// executing both [`ResilientStreamClient`] and [`NaiveStreamClient`] over live transport paths.
#[must_use]
pub fn run_stream_probe_suite(
    seed: u64,
    transport_filter: ProbeTransportFilter,
    omit_timing: bool,
) -> StreamProbeReport {
    let start = Instant::now();
    let mut rng = SeededRng::new(seed ^ 0x57E4_A0B3_2026_0300);
    let mut probes = Vec::new();

    let run_sse = matches!(
        transport_filter,
        ProbeTransportFilter::All | ProbeTransportFilter::Sse
    );
    let run_stdio = matches!(
        transport_filter,
        ProbeTransportFilter::All | ProbeTransportFilter::Stdio
    );

    if run_sse {
        probes.push(probe_sse_cancel_inflight_race(seed));
        probes.push(probe_sse_partial_frame_fragmentation(&mut rng, seed));
        probes.push(probe_sse_mid_stream_eof_cut(&mut rng, seed));
        probes.push(probe_sse_progress_notification_flood(&mut rng, seed));
        probes.push(probe_sse_out_of_order_correlation(&mut rng));
    }

    if run_stdio {
        probes.push(probe_stdio_cancel_inflight_race());
        probes.push(probe_stdio_partial_frame_fragmentation(&mut rng));
        probes.push(probe_stdio_mid_stream_eof_cut(&mut rng));
        probes.push(probe_stdio_progress_notification_flood(&mut rng));
        probes.push(probe_stdio_out_of_order_correlation(&mut rng));
    }

    let total_probes = probes.len();
    let resilient_passed = probes.iter().filter(|p| p.resilient_passed).count();
    let resilient_failed = total_probes.saturating_sub(resilient_passed);
    let naive_passed = probes.iter().filter(|p| p.naive_passed).count();
    let naive_failed = total_probes.saturating_sub(naive_passed);

    let elapsed_ms = if omit_timing {
        None
    } else {
        Some(u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX))
    };

    let mut report = StreamProbeReport {
        schema_version: "1.0".to_string(),
        seed,
        transport_filter,
        total_probes,
        resilient_passed,
        resilient_failed,
        naive_passed,
        naive_failed,
        probes,
        deterministic_sha256: String::new(),
        elapsed_ms,
    };
    report.deterministic_sha256 = report.compute_deterministic_sha256();
    report
}

fn utf8_cassette() -> Cassette {
    let mut base = demo_ops_cassette();
    base.interactions.insert(
        0,
        CassetteInteraction::new(
            "tools/call",
            Some("search_orders".to_string()),
            json!({"query": "€売上-fragment"}),
            Ok(json!({
                "orders": [{"order_id": "ord-utf8", "label": "€売上-verified"}],
                "total": 1
            })),
        ),
    );
    base
}

fn raw_http_post(
    addr: SocketAddr,
    path: &str,
    accept: &str,
    body: &[u8],
    extra_headers: &[(&str, &str)],
) -> std::io::Result<TcpStream> {
    let mut stream = TcpStream::connect(addr)?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nAccept: {accept}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra_headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes())?;
    stream.write_all(body)?;
    stream.flush()?;
    Ok(stream)
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|pos| pos + 4)
}

fn find_crlf(buf: &[u8]) -> Option<usize> {
    buf.windows(2).position(|w| w == b"\r\n")
}

/// Helper writer forwarding each completed `\n`-delimited line over an `mpsc::Sender<String>`
/// while retaining all raw written bytes for deterministic post-run inspection.
struct ChannelLineWriter {
    tx: mpsc::Sender<String>,
    pending: Vec<u8>,
    all_bytes: Vec<u8>,
}

impl ChannelLineWriter {
    fn new(tx: mpsc::Sender<String>) -> Self {
        Self {
            tx,
            pending: Vec::new(),
            all_bytes: Vec::new(),
        }
    }
}

impl Write for ChannelLineWriter {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.all_bytes.extend_from_slice(buf);
        self.pending.extend_from_slice(buf);
        while let Some(pos) = self.pending.iter().position(|&b| b == b'\n') {
            let line_bytes: Vec<u8> = self.pending.drain(..=pos).collect();
            if let Ok(line) = String::from_utf8(line_bytes) {
                let _ = self.tx.send(line);
            }
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Creates a connected loopback OS TCP socket pair `(writer, reader)` acting as an in-process
/// unidirectional byte pipe with `TCP_NODELAY` enabled and zero external process dependencies.
fn loopback_byte_pipe() -> std::io::Result<(TcpStream, TcpStream)> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let addr = listener.local_addr()?;
    let writer = TcpStream::connect(addr)?;
    let (reader, _) = listener.accept()?;
    let _ = writer.set_nodelay(true);
    let _ = reader.set_nodelay(true);
    let _ = writer.set_write_timeout(Some(Duration::from_secs(5)));
    let _ = reader.set_read_timeout(Some(Duration::from_secs(5)));
    Ok((writer, reader))
}

/// Transparent `Read` wrapper forwarding the caller's exact buffer untouched to `inner.read(buf)`
/// and signaling `tx` after each non-empty OS read so a fragmenting writer releases the next chunk
/// deterministically without kernel buffer coalescing.
struct SignalOnRead<R> {
    inner: R,
    tx: mpsc::Sender<()>,
}

impl<R> SignalOnRead<R> {
    fn new(inner: R, tx: mpsc::Sender<()>) -> Self {
        Self { inner, tx }
    }
}

impl<R: Read> Read for SignalOnRead<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let n = self.inner.read(buf)?;
        if n > 0 {
            let _ = self.tx.send(());
        }
        Ok(n)
    }
}

fn spawn_stdio_cancel_upstream(
    srv_in: TcpStream,
    mut srv_out: TcpStream,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let reader = BufReader::new(srv_in);
        for line in reader.lines() {
            let Ok(line) = line else {
                break;
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(msg) = serde_json::from_str::<Value>(trimmed) else {
                continue;
            };
            if msg.get("method").and_then(Value::as_str) == Some(METHOD_CANCELLED) {
                let rid = msg
                    .get("params")
                    .and_then(|p| p.get("requestId"))
                    .cloned()
                    .unwrap_or(Value::Null);
                let ghost = json!({"jsonrpc": "2.0", "id": rid, "result": {"ghost": true}});
                if writeln!(srv_out, "{ghost}").is_err() || srv_out.flush().is_err() {
                    break;
                }
                continue;
            }
            if let Some(rid) = msg.get("id") {
                if rid == &json!(99) {
                    let prog = json!({
                        "jsonrpc": "2.0",
                        "method": METHOD_PROGRESS,
                        "params": {"progressToken": "ready-99", "progress": 1, "total": 1}
                    });
                    if writeln!(srv_out, "{prog}").is_err() || srv_out.flush().is_err() {
                        break;
                    }
                } else {
                    let done = json!({"jsonrpc": "2.0", "id": rid, "result": {"done": true}});
                    if writeln!(srv_out, "{done}").is_err() || srv_out.flush().is_err() {
                        break;
                    }
                }
            }
        }
    })
}

fn spawn_stdio_fragmenting_upstream(
    srv_in: TcpStream,
    mut srv_out: TcpStream,
    fragment_chunk_bytes: Option<usize>,
    ack_rx: Option<mpsc::Receiver<()>>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let reader = BufReader::new(srv_in);
        for line in reader.lines() {
            let Ok(line) = line else {
                break;
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(msg) = serde_json::from_str::<Value>(trimmed) else {
                continue;
            };
            let rid = msg.get("id").cloned().unwrap_or(Value::Null);
            let mut payload = serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": rid,
                "result": {"label": "€売上-stdio", "ok": true}
            }))
            .unwrap_or_default();
            payload.push(b'\n');

            match fragment_chunk_bytes.filter(|&sz| sz > 0) {
                Some(chunk_sz) => {
                    let mut offset = 0usize;
                    while offset < payload.len() {
                        let end = (offset + chunk_sz).min(payload.len());
                        if srv_out.write_all(&payload[offset..end]).is_err()
                            || srv_out.flush().is_err()
                        {
                            return;
                        }
                        offset = end;
                        if offset < payload.len() {
                            if let Some(ref rx) = ack_rx {
                                if rx.recv_timeout(Duration::from_secs(2)).is_err() {
                                    return;
                                }
                            }
                        }
                    }
                }
                None => {
                    if srv_out.write_all(&payload).is_err() || srv_out.flush().is_err() {
                        return;
                    }
                }
            }
        }
    })
}

fn spawn_stdio_eof_cut_upstream(
    srv_in: TcpStream,
    mut srv_out: TcpStream,
    cut_pct: usize,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let reader = BufReader::new(srv_in);
        for line in reader.lines() {
            let Ok(line) = line else {
                break;
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(msg) = serde_json::from_str::<Value>(trimmed) else {
                continue;
            };
            let rid = msg.get("id").cloned().unwrap_or(Value::Null);
            let full = serde_json::to_vec(&json!({
                "jsonrpc": "2.0",
                "id": rid,
                "result": {"orders": [{"order_id": "ord-eof"}]}
            }))
            .unwrap_or_default();
            let cut_len = ((full.len() * cut_pct) / 100).clamp(1, full.len().saturating_sub(1));
            let _ = srv_out.write_all(&full[..cut_len]);
            let _ = srv_out.flush();
            // Abruptly close stdout mid-frame without trailing newline or complete JSON.
            break;
        }
    })
}

fn spawn_stdio_progress_upstream(
    srv_in: TcpStream,
    mut srv_out: TcpStream,
    n_progress: u32,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let reader = BufReader::new(srv_in);
        for line in reader.lines() {
            let Ok(line) = line else {
                break;
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let Ok(msg) = serde_json::from_str::<Value>(trimmed) else {
                continue;
            };
            let rid = msg.get("id").cloned().unwrap_or(Value::Null);
            if writeln!(srv_out, "DEBUG: stray non-JSON stdout banner").is_err() {
                break;
            }
            for step in 1..=n_progress {
                let prog = json!({
                    "jsonrpc": "2.0",
                    "method": METHOD_PROGRESS,
                    "params": {"progressToken": "stdio-tok", "progress": step, "total": n_progress}
                });
                if writeln!(srv_out, "{prog}").is_err() {
                    return;
                }
            }
            let resp = json!({"jsonrpc": "2.0", "id": rid, "result": {"ok": true}});
            if writeln!(srv_out, "{resp}").is_err() || srv_out.flush().is_err() {
                break;
            }
        }
    })
}

fn spawn_stdio_out_of_order_upstream(
    srv_in: TcpStream,
    mut srv_out: TcpStream,
    perm: Vec<usize>,
) -> thread::JoinHandle<()> {
    thread::spawn(move || {
        let reader = BufReader::new(srv_in);
        let mut reqs = Vec::new();
        for line in reader.lines() {
            let Ok(line) = line else {
                break;
            };
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            if let Ok(msg) = serde_json::from_str::<Value>(trimmed) {
                reqs.push(msg);
            }
        }
        for idx in perm {
            if let Some(req) = reqs.get(idx) {
                let rid = req.get("id").cloned().unwrap_or(Value::Null);
                let slot = req
                    .get("params")
                    .and_then(|p| p.get("slot"))
                    .and_then(Value::as_u64)
                    .unwrap_or(0);
                let resp = json!({"jsonrpc": "2.0", "id": rid, "result": {"slot": slot}});
                if writeln!(srv_out, "{resp}").is_err() {
                    break;
                }
            }
        }
        let _ = srv_out.flush();
    })
}

fn probe_sse_cancel_inflight_race(seed: u64) -> ProbeOutcome {
    let resilient = ResilientStreamClient;
    let naive = NaiveStreamClient;

    let suppress_call = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 77,
        "method": "tools/call",
        "params": {
            "name": "create_invoice",
            "arguments": {"account_id": "acct-cancel", "amount_cents": 1900, "idempotency_key": "idem-77"}
        }
    }))
    .unwrap_or_default();
    let ghost_call_a = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 77,
        "method": "tools/call",
        "params": {
            "name": "create_invoice",
            "arguments": {"account_id": "acct-cancel", "amount_cents": 1900, "idempotency_key": "idem-77a"}
        }
    }))
    .unwrap_or_default();
    let ghost_call_b = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 77,
        "method": "tools/call",
        "params": {
            "name": "create_invoice",
            "arguments": {"account_id": "acct-cancel", "amount_cents": 1900, "idempotency_key": "idem-77b"}
        }
    }))
    .unwrap_or_default();
    let cancel_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "method": METHOD_CANCELLED,
        "params": {"requestId": 77, "reason": "client aborted in-flight call"}
    }))
    .unwrap_or_default();

    // 1. Suppressing MCP proxy (default emit_ghost_after_cancel: false) and ghost-emitting buggy
    //    proxy (emit_ghost_after_cancel: true) run concurrently on loopback TCP.
    let suppress_cancel = cancel_body.clone();
    let suppress_thread = thread::spawn(move || -> Option<(HttpResponse, u32, u32)> {
        let proxy = SseProxyHandle::start_replay_with_profile(
            SseProxyConfig {
                listen_addr: "127.0.0.1:0".to_string(),
                cassette: demo_ops_cassette(),
                schedule: FaultSchedule::named("clean", vec![], ExpectedResolution::MustRecover),
                seed,
                invariants: InvariantConfig::default(),
                baseline_healthy_calls: 1,
            },
            StreamChaosProfile {
                replay_delay_ms: 150,
                ..StreamChaosProfile::default()
            },
        )
        .ok()?;
        let addr = proxy.addr();
        let req_thread = thread::spawn(move || {
            let mut s = raw_http_post(
                addr,
                "/mcp",
                "application/json",
                &suppress_call,
                &[("Mcp-Session-Id", "sess-probe-suppress")],
            )
            .ok()?;
            read_http_response(&mut s).ok()
        });
        let scope = ClientScope::McpSession("sess-probe-suppress".to_string());
        if proxy.wait_until_in_flight(&scope, &JsonRpcId::Number(77), Duration::from_secs(2)) {
            if let Ok(mut cs) = raw_http_post(
                addr,
                "/mcp",
                "application/json",
                &suppress_cancel,
                &[("Mcp-Session-Id", "sess-probe-suppress")],
            ) {
                let _ = read_http_response(&mut cs);
            }
        }
        let resp = req_thread.join().ok().flatten()?;
        let rep = proxy.shutdown();
        Some((
            resp,
            rep.suppressed_ghost_responses,
            rep.duplicate_side_effects,
        ))
    });

    // 2. Buggy ghost-emitting loopback proxy (emit_ghost_after_cancel: true) exercised by BOTH
    //    ResilientStreamClient (session A) and NaiveStreamClient (session B).
    let ghost_proxy = SseProxyHandle::start_replay_with_profile(
        SseProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            cassette: demo_ops_cassette(),
            schedule: FaultSchedule::named("clean", vec![], ExpectedResolution::MustRecover),
            seed,
            invariants: InvariantConfig::default(),
            baseline_healthy_calls: 2,
        },
        StreamChaosProfile {
            replay_delay_ms: 150,
            emit_ghost_after_cancel: true,
            ..StreamChaosProfile::default()
        },
    );

    let (resilient_ghost_discarded, naive_ghost_discarded, ghost_bytes) = match ghost_proxy {
        Ok(proxy) => {
            let addr = proxy.addr();
            let req_a = thread::spawn(move || {
                let mut s = raw_http_post(
                    addr,
                    "/mcp",
                    "application/json",
                    &ghost_call_a,
                    &[("Mcp-Session-Id", "sess-ghost-resilient")],
                )
                .ok()?;
                read_http_response(&mut s).ok()
            });
            let req_b = thread::spawn(move || {
                let mut s = raw_http_post(
                    addr,
                    "/mcp",
                    "application/json",
                    &ghost_call_b,
                    &[("Mcp-Session-Id", "sess-ghost-naive")],
                )
                .ok()?;
                read_http_response(&mut s).ok()
            });

            let scope_a = ClientScope::McpSession("sess-ghost-resilient".to_string());
            let scope_b = ClientScope::McpSession("sess-ghost-naive".to_string());
            if proxy.wait_until_in_flight(&scope_a, &JsonRpcId::Number(77), Duration::from_secs(2))
            {
                if let Ok(mut cs) = raw_http_post(
                    addr,
                    "/mcp",
                    "application/json",
                    &cancel_body,
                    &[("Mcp-Session-Id", "sess-ghost-resilient")],
                ) {
                    let _ = read_http_response(&mut cs);
                }
            }
            if proxy.wait_until_in_flight(&scope_b, &JsonRpcId::Number(77), Duration::from_secs(2))
            {
                if let Ok(mut cs) = raw_http_post(
                    addr,
                    "/mcp",
                    "application/json",
                    &cancel_body,
                    &[("Mcp-Session-Id", "sess-ghost-naive")],
                ) {
                    let _ = read_http_response(&mut cs);
                }
            }

            let resp_a = req_a.join().ok().flatten();
            let resp_b = req_b.join().ok().flatten();
            let ghost_rep = proxy.shutdown();

            let mut cancelled = HashSet::new();
            cancelled.insert(JsonRpcId::Number(77));

            let res_ok = ghost_rep.suppressed_ghost_responses == 0
                && resp_a.as_ref().is_some_and(|r| {
                    !resilient.accept_mcp_response_respecting_cancels(r, &cancelled)
                });
            let naive_ok = resp_b
                .as_ref()
                .is_some_and(|r| !naive.accept_mcp_response_ignoring_cancels(r));
            let bytes = resp_b.as_ref().map_or(0, |r| r.body.len());
            (res_ok, naive_ok, bytes)
        }
        Err(_) => (false, false, 0),
    };

    let (proxy_suppressed_ok, suppressed_count) = match suppress_thread.join().ok().flatten() {
        Some((resp, suppressed, dup_writes)) => {
            let mut cancelled = HashSet::new();
            cancelled.insert(JsonRpcId::Number(77));
            let ok = resp.status == 202
                && !resilient.accept_mcp_response_respecting_cancels(&resp, &cancelled)
                && suppressed == 1
                && dup_writes == 0;
            (ok, suppressed)
        }
        None => (false, 0),
    };

    ProbeOutcome {
        kind: StreamProbeKind::CancelInflightRace,
        transport: "sse".to_string(),
        resilient_passed: proxy_suppressed_ok && resilient_ghost_discarded,
        naive_passed: naive_ghost_discarded,
        detail: "in-flight notifications/cancelled suppressed ghost response on /mcp with 0 duplicate commits".to_string(),
        suppressed_ghost_responses: suppressed_count,
        bytes_reassembled: ghost_bytes,
    }
}

fn probe_sse_partial_frame_fragmentation(rng: &mut SeededRng, seed: u64) -> ProbeOutcome {
    let chunk_sz = 1 + rng.gen_below_usize(7);
    let profile = StreamChaosProfile {
        fragment_chunk_bytes: Some(chunk_sz),
        use_chunked_encoding: true,
        force_sse_response: true,
        ..StreamChaosProfile::default()
    };
    let Ok(proxy) = SseProxyHandle::start_replay_with_profile(
        SseProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            cassette: utf8_cassette(),
            schedule: FaultSchedule::named("clean", vec![], ExpectedResolution::MustRecover),
            seed,
            invariants: InvariantConfig::default(),
            baseline_healthy_calls: 2,
        },
        profile,
    ) else {
        return ProbeOutcome {
            kind: StreamProbeKind::PartialFrameFragmentation,
            transport: "sse".to_string(),
            resilient_passed: false,
            naive_passed: false,
            detail: "failed to bind fragmentation proxy".to_string(),
            suppressed_ghost_responses: 0,
            bytes_reassembled: 0,
        };
    };

    let req_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 21,
        "method": "tools/call",
        "params": {
            "name": "search_orders",
            "arguments": {"query": "€売上-fragment"}
        }
    }))
    .unwrap_or_default();

    let resilient = ResilientStreamClient;
    let naive = NaiveStreamClient;
    let (resilient_passed, bytes_reassembled) = resilient.post_reassemble_chunked_sse(
        proxy.addr(),
        &req_body,
        &JsonRpcId::Number(21),
        "€売上-verified",
    );
    let naive_passed = naive.post_parse_individual_wire_chunks(
        proxy.addr(),
        &req_body,
        &JsonRpcId::Number(21),
        "€売上-verified",
    );
    let _ = proxy.shutdown();

    ProbeOutcome {
        kind: StreamProbeKind::PartialFrameFragmentation,
        transport: "sse".to_string(),
        resilient_passed,
        naive_passed,
        detail: format!("chunked SSE reassembled multibyte UTF-8 across {chunk_sz}-byte fragments"),
        suppressed_ghost_responses: 0,
        bytes_reassembled,
    }
}

fn probe_sse_mid_stream_eof_cut(rng: &mut SeededRng, seed: u64) -> ProbeOutcome {
    let cut_pct = (35 + rng.gen_below_u64(30)) as u8;

    let Ok(chunked_proxy) = SseProxyHandle::start_replay_with_profile(
        SseProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            cassette: demo_ops_cassette(),
            schedule: FaultSchedule::named("clean", vec![], ExpectedResolution::MustRecover),
            seed,
            invariants: InvariantConfig::default(),
            baseline_healthy_calls: 2,
        },
        StreamChaosProfile {
            use_chunked_encoding: true,
            fragment_chunk_bytes: Some(5),
            mid_stream_eof_percent: Some(cut_pct),
            ..StreamChaosProfile::default()
        },
    ) else {
        return ProbeOutcome {
            kind: StreamProbeKind::MidStreamEofCut,
            transport: "sse".to_string(),
            resilient_passed: false,
            naive_passed: false,
            detail: "failed to bind chunked mid-stream EOF proxy".to_string(),
            suppressed_ghost_responses: 0,
            bytes_reassembled: 0,
        };
    };

    let Ok(cl_proxy) = SseProxyHandle::start_replay_with_profile(
        SseProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            cassette: demo_ops_cassette(),
            schedule: FaultSchedule::named("clean", vec![], ExpectedResolution::MustRecover),
            seed,
            invariants: InvariantConfig::default(),
            baseline_healthy_calls: 2,
        },
        StreamChaosProfile {
            use_chunked_encoding: false,
            fragment_chunk_bytes: Some(4),
            mid_stream_eof_percent: Some(cut_pct),
            ..StreamChaosProfile::default()
        },
    ) else {
        let _ = chunked_proxy.shutdown();
        return ProbeOutcome {
            kind: StreamProbeKind::MidStreamEofCut,
            transport: "sse".to_string(),
            resilient_passed: false,
            naive_passed: false,
            detail: "failed to bind Content-Length mid-stream EOF proxy".to_string(),
            suppressed_ghost_responses: 0,
            bytes_reassembled: 0,
        };
    };

    let req_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 31,
        "method": "tools/call",
        "params": {
            "name": "search_orders",
            "arguments": {"query": "priority"}
        }
    }))
    .unwrap_or_default();

    let resilient = ResilientStreamClient;
    let naive = NaiveStreamClient;

    // Both clients talk to BOTH live loopback proxies (chunked cut + short Content-Length cut).
    let res_rejected_chunked = resilient
        .post_strict_http(chunked_proxy.addr(), "application/json", &req_body, &[])
        .is_err();
    let res_rejected_cl = resilient
        .post_strict_http(cl_proxy.addr(), "application/json", &req_body, &[])
        .is_err();

    let naive_chunked = naive.post_lenient_eof_http(chunked_proxy.addr(), &req_body);
    let naive_cl = naive.post_lenient_eof_http(cl_proxy.addr(), &req_body);
    let bytes_seen = naive_cl.unwrap_or(0);

    let _ = chunked_proxy.shutdown();
    let _ = cl_proxy.shutdown();

    ProbeOutcome {
        kind: StreamProbeKind::MidStreamEofCut,
        transport: "sse".to_string(),
        resilient_passed: res_rejected_chunked && res_rejected_cl,
        naive_passed: naive_chunked.is_err() && naive_cl.is_err(),
        detail: format!(
            "rejected abrupt mid-stream EOF cut at {cut_pct}% on both chunked and Content-Length streams"
        ),
        suppressed_ghost_responses: 0,
        bytes_reassembled: bytes_seen,
    }
}

fn probe_sse_progress_notification_flood(rng: &mut SeededRng, seed: u64) -> ProbeOutcome {
    let n_progress = 3 + (rng.gen_below_u64(5) as u32);
    let profile = StreamChaosProfile {
        force_sse_response: true,
        progress_events_per_call: n_progress,
        ..StreamChaosProfile::default()
    };
    let Ok(proxy) = SseProxyHandle::start_replay_with_profile(
        SseProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            cassette: demo_ops_cassette(),
            schedule: FaultSchedule::named("clean", vec![], ExpectedResolution::MustRecover),
            seed,
            invariants: InvariantConfig::default(),
            baseline_healthy_calls: 2,
        },
        profile,
    ) else {
        return ProbeOutcome {
            kind: StreamProbeKind::ProgressNotificationFlood,
            transport: "sse".to_string(),
            resilient_passed: false,
            naive_passed: false,
            detail: "failed to bind progress flood proxy".to_string(),
            suppressed_ghost_responses: 0,
            bytes_reassembled: 0,
        };
    };

    let req_with_token = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 41,
        "method": "tools/call",
        "params": {
            "name": "search_orders",
            "arguments": {"query": "priority"},
            "_meta": {"progressToken": "tok-41"}
        }
    }))
    .unwrap_or_default();

    let resilient = ResilientStreamClient;
    let naive = NaiveStreamClient;
    let (resilient_passed, bytes_reassembled) = resilient.post_drain_progress_sse(
        proxy.addr(),
        &req_with_token,
        &JsonRpcId::Number(41),
        n_progress,
    );
    let naive_passed =
        naive.post_expect_first_sse_frame(proxy.addr(), &req_with_token, &JsonRpcId::Number(41));
    let _ = proxy.shutdown();

    ProbeOutcome {
        kind: StreamProbeKind::ProgressNotificationFlood,
        transport: "sse".to_string(),
        resilient_passed,
        naive_passed,
        detail: format!(
            "drained {n_progress} strictly increasing progress frames before final SSE response"
        ),
        suppressed_ghost_responses: 0,
        bytes_reassembled,
    }
}

fn deterministic_non_identity_permutation(rng: &mut SeededRng, len: usize) -> Vec<usize> {
    let mut order: Vec<usize> = (0..len).collect();
    for i in (1..len).rev() {
        let j = rng.gen_below_usize(i + 1);
        order.swap(i, j);
    }
    if order.iter().enumerate().all(|(i, &v)| i == v) && len >= 2 {
        order.swap(0, 1);
    }
    order
}

fn probe_sse_out_of_order_correlation(rng: &mut SeededRng) -> ProbeOutcome {
    let expected_ids = [
        JsonRpcId::Number(1),
        JsonRpcId::String("1".to_string()),
        JsonRpcId::Number(2),
        JsonRpcId::String("2".to_string()),
    ];
    let perm = deterministic_non_identity_permutation(rng, expected_ids.len());
    let batch_body = serde_json::to_vec(&json!([
        {"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {"slot": 0}},
        {"jsonrpc": "2.0", "id": "1", "method": "ping", "params": {"slot": 1}},
        {"jsonrpc": "2.0", "id": 2, "method": "ping", "params": {"slot": 2}},
        {"jsonrpc": "2.0", "id": "2", "method": "ping", "params": {"slot": 3}}
    ]))
    .unwrap_or_default();

    let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
        return ProbeOutcome {
            kind: StreamProbeKind::OutOfOrderResponseCorrelation,
            transport: "sse".to_string(),
            resilient_passed: false,
            naive_passed: false,
            detail: "failed to bind loopback out-of-order SSE server".to_string(),
            suppressed_ghost_responses: 0,
            bytes_reassembled: 0,
        };
    };
    let Ok(addr) = listener.local_addr() else {
        return ProbeOutcome {
            kind: StreamProbeKind::OutOfOrderResponseCorrelation,
            transport: "sse".to_string(),
            resilient_passed: false,
            naive_passed: false,
            detail: "failed to read loopback SSE server address".to_string(),
            suppressed_ghost_responses: 0,
            bytes_reassembled: 0,
        };
    };

    // Live loopback HTTP/SSE server serving 2 clients (ResilientStreamClient + NaiveStreamClient)
    // with the SeededRng-permuted SSE response batch.
    let server_perm = perm;
    let server_thread = thread::spawn(move || {
        for _ in 0..2 {
            let Ok((mut stream, _)) = listener.accept() else {
                break;
            };
            let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
            let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
            let Ok(Some(req)) = read_http_request(&mut stream) else {
                continue;
            };
            let items: Vec<Value> = serde_json::from_slice(&req.body).unwrap_or_default();
            let mut sse_body = String::new();
            for &idx in &server_perm {
                if let Some(item) = items.get(idx) {
                    let id: JsonRpcId = item
                        .get("id")
                        .and_then(|v| serde_json::from_value(v.clone()).ok())
                        .unwrap_or(JsonRpcId::Null);
                    let slot = item
                        .get("params")
                        .and_then(|p| p.get("slot"))
                        .and_then(Value::as_u64)
                        .unwrap_or(0);
                    let resp = JsonRpcResponse::success(id, json!({"slot": slot}));
                    let line = serde_json::to_string(&resp).unwrap_or_default();
                    sse_body.push_str(&format!("event: message\ndata: {line}\n\n"));
                }
            }
            let head = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                sse_body.len()
            );
            let _ = stream.write_all(head.as_bytes());
            let _ = stream.write_all(sse_body.as_bytes());
            let _ = stream.flush();
        }
    });

    let resilient = ResilientStreamClient;
    let naive = NaiveStreamClient;
    let (resilient_ok, bytes) =
        resilient.post_correlate_sse_batch(addr, &batch_body, &expected_ids);
    let naive_ok = naive.post_correlate_sse_batch_fifo(addr, &batch_body, &expected_ids);
    let _ = server_thread.join();

    ProbeOutcome {
        kind: StreamProbeKind::OutOfOrderResponseCorrelation,
        transport: "sse".to_string(),
        resilient_passed: resilient_ok,
        naive_passed: naive_ok,
        detail:
            "correlated pipelined SSE batch by type-exact JsonRpcId across permuted reply order"
                .to_string(),
        suppressed_ghost_responses: 0,
        bytes_reassembled: bytes,
    }
}

fn probe_stdio_cancel_inflight_race() -> ProbeOutcome {
    let resilient = ResilientStreamClient;
    let naive = NaiveStreamClient;

    let (resilient_passed, suppressed_ghost_responses) = resilient.run_stdio_cancel_race();

    let (naive_passed, ghost_bytes) = (|| -> Option<(bool, usize)> {
        let (up_in, srv_in) = loopback_byte_pipe().ok()?;
        let (srv_out, up_out) = loopback_byte_pipe().ok()?;
        let srv = spawn_stdio_cancel_upstream(srv_in, srv_out);
        let outcome = naive.run_stdio_cancel_ignoring_cancels(up_in, up_out);
        let _ = srv.join();
        Some(outcome)
    })()
    .unwrap_or((false, 0));

    ProbeOutcome {
        kind: StreamProbeKind::CancelInflightRace,
        transport: "stdio".to_string(),
        resilient_passed,
        naive_passed,
        detail: "live stdio proxy suppressed late ghost response after in-flight notifications/cancelled".to_string(),
        suppressed_ghost_responses,
        bytes_reassembled: ghost_bytes,
    }
}

fn probe_stdio_partial_frame_fragmentation(rng: &mut SeededRng) -> ProbeOutcome {
    let chunk_sz = 1 + rng.gen_below_usize(7);
    let req_line = r#"{"jsonrpc":"2.0","id":"utf8-stdio","method":"ping"}"#.to_string() + "\n";
    let target_id = JsonRpcId::String("utf8-stdio".to_string());
    let resilient = ResilientStreamClient;
    let naive = NaiveStreamClient;

    // 1. Resilient run through live stdio proxy over real loopback byte pipes with paced chunk_sz writes.
    let (resilient_ok, bytes_reassembled) = (|| -> Option<(bool, usize)> {
        let (up_in, srv_in) = loopback_byte_pipe().ok()?;
        let (srv_out, up_out) = loopback_byte_pipe().ok()?;
        let (ack_tx, ack_rx) = mpsc::channel();
        let srv = spawn_stdio_fragmenting_upstream(srv_in, srv_out, Some(chunk_sz), Some(ack_rx));

        let mut proxy_out = Vec::new();
        let proxy_ok = run_stdio_proxy_over_streams(
            BufReader::new(std::io::Cursor::new(req_line.as_bytes().to_vec())),
            &mut proxy_out,
            SignalOnRead::new(up_out, ack_tx),
            up_in,
            StdioStreamConfig {
                schedule: FaultSchedule::named("clean", vec![], ExpectedResolution::MustRecover),
                seed: 1,
                invariants: InvariantConfig::default(),
                baseline_healthy_calls: 1,
                cassette_out: None,
                report_out: None,
                enforce_invariants: false,
                upstream_timeout: Duration::from_secs(5),
            },
        )
        .is_ok();
        let _ = srv.join();
        let ok = proxy_ok
            && resilient.parse_stdio_reassembled_response(&proxy_out, &target_id, "€売上-stdio");
        Some((ok, proxy_out.len()))
    })()
    .unwrap_or((false, 0));

    // 2. Naive client performs a single 4096-byte read directly on the fragmented byte pipe.
    let naive_ok = (|| -> Option<bool> {
        let (mut up_in, srv_in) = loopback_byte_pipe().ok()?;
        let (srv_out, up_out) = loopback_byte_pipe().ok()?;
        let (ack_tx, ack_rx) = mpsc::channel();
        let srv = spawn_stdio_fragmenting_upstream(srv_in, srv_out, Some(chunk_sz), Some(ack_rx));

        up_in.write_all(req_line.as_bytes()).ok()?;
        up_in.flush().ok()?;
        drop(up_in);

        let ok = naive.read_stdio_single_read(
            SignalOnRead::new(up_out, ack_tx),
            &target_id,
            "€売上-stdio",
        );
        let _ = srv.join();
        Some(ok)
    })()
    .unwrap_or(false);

    ProbeOutcome {
        kind: StreamProbeKind::PartialFrameFragmentation,
        transport: "stdio".to_string(),
        resilient_passed: resilient_ok,
        naive_passed: naive_ok,
        detail: format!(
            "live stdio proxy and line reader reassembled multibyte UTF-8 across {chunk_sz}-byte writes"
        ),
        suppressed_ghost_responses: 0,
        bytes_reassembled,
    }
}

fn probe_stdio_mid_stream_eof_cut(rng: &mut SeededRng) -> ProbeOutcome {
    let cut_pct = (35 + rng.gen_below_u64(30)) as usize;
    let req_line = r#"{"jsonrpc":"2.0","id":55,"method":"tools/call","params":{"name":"search_orders","arguments":{"query":"priority"}}}"#.to_string() + "\n";
    let resilient = ResilientStreamClient;
    let naive = NaiveStreamClient;

    // 1. Resilient run through live stdio proxy wired to the abrupt-EOF upstream.
    let resilient_ok = (|| -> Option<bool> {
        let (up_in, srv_in) = loopback_byte_pipe().ok()?;
        let (srv_out, up_out) = loopback_byte_pipe().ok()?;
        let srv = spawn_stdio_eof_cut_upstream(srv_in, srv_out, cut_pct);

        let mut proxy_out = Vec::new();
        let proxy_ran = run_stdio_proxy_over_streams(
            BufReader::new(std::io::Cursor::new(req_line.as_bytes().to_vec())),
            &mut proxy_out,
            up_out,
            up_in,
            StdioStreamConfig {
                schedule: FaultSchedule::named("clean", vec![], ExpectedResolution::MustRecover),
                seed: 1,
                invariants: InvariantConfig::default(),
                baseline_healthy_calls: 1,
                cassette_out: None,
                report_out: None,
                enforce_invariants: false,
                upstream_timeout: Duration::from_secs(5),
            },
        )
        .is_ok();
        let _ = srv.join();
        Some(
            proxy_ran
                && resilient.verify_stdio_rejected_truncated(&proxy_out, &JsonRpcId::Number(55)),
        )
    })()
    .unwrap_or(false);

    // 2. Naive client reads raw bytes directly from the exact same abrupt-EOF upstream.
    let (naive_passed, cut_bytes_len) = (|| -> Option<(bool, usize)> {
        let (up_in, srv_in) = loopback_byte_pipe().ok()?;
        let (srv_out, up_out) = loopback_byte_pipe().ok()?;
        let srv = spawn_stdio_eof_cut_upstream(srv_in, srv_out, cut_pct);
        let outcome = naive.send_stdio_eof_lenient(up_in, up_out, &req_line);
        let _ = srv.join();
        let cut_len = outcome.unwrap_or(0);
        Some((outcome.is_err(), cut_len))
    })()
    .unwrap_or((false, 0));

    ProbeOutcome {
        kind: StreamProbeKind::MidStreamEofCut,
        transport: "stdio".to_string(),
        resilient_passed: resilient_ok,
        naive_passed,
        detail: format!("live stdio proxy rejected abrupt mid-frame EOF at {cut_pct}%"),
        suppressed_ghost_responses: 0,
        bytes_reassembled: cut_bytes_len,
    }
}

fn probe_stdio_progress_notification_flood(rng: &mut SeededRng) -> ProbeOutcome {
    let n_progress = 3 + (rng.gen_below_u64(5) as u32);
    let req_line = r#"{"jsonrpc":"2.0","id":61,"method":"ping","params":{"_meta":{"progressToken":"stdio-tok"}}}"#.to_string() + "\n";
    let resilient = ResilientStreamClient;
    let naive = NaiveStreamClient;

    let (proxy_ok, out_text) = (|| -> Option<(bool, String)> {
        let (up_in, srv_in) = loopback_byte_pipe().ok()?;
        let (srv_out, up_out) = loopback_byte_pipe().ok()?;
        let srv = spawn_stdio_progress_upstream(srv_in, srv_out, n_progress);

        let mut proxy_out = Vec::new();
        let ok = run_stdio_proxy_over_streams(
            BufReader::new(std::io::Cursor::new(req_line.into_bytes())),
            &mut proxy_out,
            up_out,
            up_in,
            StdioStreamConfig {
                schedule: FaultSchedule::named("clean", vec![], ExpectedResolution::MustRecover),
                seed: 1,
                invariants: InvariantConfig::default(),
                baseline_healthy_calls: 1,
                cassette_out: None,
                report_out: None,
                enforce_invariants: false,
                upstream_timeout: Duration::from_secs(5),
            },
        )
        .is_ok();
        let _ = srv.join();
        Some((ok, String::from_utf8(proxy_out).unwrap_or_default()))
    })()
    .unwrap_or_default();

    let resilient_passed =
        proxy_ok && resilient.drain_stdio_progress(&out_text, &JsonRpcId::Number(61), n_progress);
    let naive_passed =
        proxy_ok && naive.expect_first_stdio_response(&out_text, &JsonRpcId::Number(61));

    ProbeOutcome {
        kind: StreamProbeKind::ProgressNotificationFlood,
        transport: "stdio".to_string(),
        resilient_passed,
        naive_passed,
        detail: format!(
            "live stdio proxy filtered stray debug line and drained {n_progress} progress frames before id 61"
        ),
        suppressed_ghost_responses: 0,
        bytes_reassembled: out_text.len(),
    }
}

fn probe_stdio_out_of_order_correlation(rng: &mut SeededRng) -> ProbeOutcome {
    let expected_ids = [
        JsonRpcId::Number(1),
        JsonRpcId::String("1".to_string()),
        JsonRpcId::Number(2),
        JsonRpcId::String("2".to_string()),
    ];
    let perm = deterministic_non_identity_permutation(rng, expected_ids.len());

    let batch_lines = [
        r#"{"jsonrpc":"2.0","id":1,"method":"ping","params":{"slot":0}}"#,
        r#"{"jsonrpc":"2.0","id":"1","method":"ping","params":{"slot":1}}"#,
        r#"{"jsonrpc":"2.0","id":2,"method":"ping","params":{"slot":2}}"#,
        r#"{"jsonrpc":"2.0","id":"2","method":"ping","params":{"slot":3}}"#,
    ]
    .join("\n")
        + "\n";

    let run_batch = || -> Option<(String, bool)> {
        let (mut up_in, srv_in) = loopback_byte_pipe().ok()?;
        let (srv_out, mut up_out) = loopback_byte_pipe().ok()?;
        let srv = spawn_stdio_out_of_order_upstream(srv_in, srv_out, perm.clone());

        up_in.write_all(batch_lines.as_bytes()).ok()?;
        up_in.flush().ok()?;
        drop(up_in);

        let mut raw = String::new();
        up_out.read_to_string(&mut raw).ok()?;
        let ok = srv.join().is_ok();
        Some((raw, ok))
    };

    let resilient = ResilientStreamClient;
    let naive = NaiveStreamClient;
    let (res_stdout, res_pipe_ok) = run_batch().unwrap_or_default();
    let (naive_stdout, naive_pipe_ok) = run_batch().unwrap_or_default();
    let resilient_ok = res_pipe_ok && resilient.correlate_stdio_batch(&expected_ids, &res_stdout);
    let naive_ok = naive_pipe_ok && naive.correlate_stdio_batch_fifo(&expected_ids, &naive_stdout);

    ProbeOutcome {
        kind: StreamProbeKind::OutOfOrderResponseCorrelation,
        transport: "stdio".to_string(),
        resilient_passed: resilient_ok,
        naive_passed: naive_ok,
        detail:
            "correlated pipelined stdio batch by type-exact JsonRpcId across permuted reply order"
                .to_string(),
        suppressed_ghost_responses: 0,
        bytes_reassembled: res_stdout.len(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn naive_stdio_single_read_succeeds_on_whole_line_and_fails_on_fragmented_writes() {
        let req_line = r#"{"jsonrpc":"2.0","id":"utf8-stdio","method":"ping"}"#.to_string() + "\n";
        let target_id = JsonRpcId::String("utf8-stdio".to_string());
        let naive = NaiveStreamClient;

        // 1. Unfragmented whole-line write over a real loopback OS byte pipe -> naive SUCCEEDS!
        {
            let (mut up_in, srv_in) = loopback_byte_pipe().expect("pipe in");
            let (srv_out, up_out) = loopback_byte_pipe().expect("pipe out");
            let srv = spawn_stdio_fragmenting_upstream(srv_in, srv_out, None, None);
            up_in.write_all(req_line.as_bytes()).expect("write req");
            up_in.flush().expect("flush req");
            drop(up_in);

            assert!(
                naive.read_stdio_single_read(up_out, &target_id, "€売上-stdio"),
                "naive 4096-byte single-read client must succeed when upstream writes a complete line"
            );
            srv.join().expect("join unfragmented server");
        }

        // 2. Fragmented write over a raw unwrapped loopback OS byte pipe -> naive FAILS!
        {
            let (mut up_in, srv_in) = loopback_byte_pipe().expect("pipe in");
            let (srv_out, up_out) = loopback_byte_pipe().expect("pipe out");
            let (release_tx, release_rx) = mpsc::channel();
            let srv = spawn_stdio_fragmenting_upstream(srv_in, srv_out, Some(3), Some(release_rx));
            up_in.write_all(req_line.as_bytes()).expect("write req");
            up_in.flush().expect("flush req");
            drop(up_in);

            assert!(
                !naive.read_stdio_single_read(up_out, &target_id, "€売上-stdio"),
                "naive single-read client must fail when upstream fragments the line across writes"
            );
            drop(release_tx);
            srv.join().expect("join fragmented server");
        }

        // 3. Same fragmented write through live stdio proxy + ResilientStreamClient -> SUCCEEDS!
        {
            let (up_in, srv_in) = loopback_byte_pipe().expect("pipe in");
            let (srv_out, up_out) = loopback_byte_pipe().expect("pipe out");
            let (ack_tx, ack_rx) = mpsc::channel();
            let srv = spawn_stdio_fragmenting_upstream(srv_in, srv_out, Some(3), Some(ack_rx));

            let mut proxy_out = Vec::new();
            run_stdio_proxy_over_streams(
                BufReader::new(std::io::Cursor::new(req_line.into_bytes())),
                &mut proxy_out,
                SignalOnRead::new(up_out, ack_tx),
                up_in,
                StdioStreamConfig {
                    schedule: FaultSchedule::named(
                        "clean",
                        vec![],
                        ExpectedResolution::MustRecover,
                    ),
                    seed: 1,
                    invariants: InvariantConfig::default(),
                    baseline_healthy_calls: 1,
                    cassette_out: None,
                    report_out: None,
                    enforce_invariants: false,
                    upstream_timeout: Duration::from_secs(5),
                },
            )
            .expect("live stdio proxy over streams");
            srv.join().expect("join paced-fragmented server");

            assert!(
                ResilientStreamClient.parse_stdio_reassembled_response(
                    &proxy_out,
                    &target_id,
                    "€売上-stdio",
                ),
                "live stdio proxy + resilient reader must reassemble 3-byte fragmented UTF-8"
            );
        }
    }
}

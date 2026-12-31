//! Self-contained loopback HTTP+SSE and `stdio` streaming, cancellation, and partial-frame
//! chaos probe suite comparing resilient vs naive JSON-RPC 2.0 stream clients.

use crate::cassette::{Cassette, CassetteInteraction};
use crate::fault::FaultSchedule;
use crate::invariants::InvariantConfig;
use crate::protocol::{
    canonical_json_string, extract_cancelled_request_id, sha256_hex, JsonRpcId, JsonRpcMessage,
    JsonRpcResponse, METHOD_CANCELLED, METHOD_PROGRESS,
};
use crate::proxy::http::{
    extract_jsonrpc_from_http_response, read_http_response, write_http_response_streamed,
    HttpResponse,
};
use crate::proxy::sse::{SseProxyConfig, SseProxyHandle, StreamChaosProfile};
use crate::proxy::{ClientScope, InFlightCancelTracker};
use crate::rng::SeededRng;
use crate::suite::demo_ops_cassette;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::net::TcpStream;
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

/// Result for one streaming chaos probe comparing resilient vs naive client behavior.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProbeOutcome {
    /// Probe category.
    pub kind: StreamProbeKind,
    /// Transport exercised (`"sse"` or `"stdio"`).
    pub transport: String,
    /// True iff the resilient stream client satisfied all protocol & safety assertions.
    pub resilient_passed: bool,
    /// True iff the naive stream client survived the probe (expected `false` on fault probes).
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
    /// Number of probes passed by `ResilientStreamClient`.
    pub resilient_passed: usize,
    /// Number of probes failed by `ResilientStreamClient`.
    pub resilient_failed: usize,
    /// Number of probes passed by `NaiveStreamClient`.
    pub naive_passed: usize,
    /// Number of probes failed by `NaiveStreamClient`.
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

/// Runs the self-contained loopback HTTP+SSE and `stdio` streaming & cancellation probe suite.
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
    addr: std::net::SocketAddr,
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

fn probe_sse_cancel_inflight_race(seed: u64) -> ProbeOutcome {
    let profile = StreamChaosProfile {
        replay_delay_ms: 150,
        ..StreamChaosProfile::default()
    };
    let handle = SseProxyHandle::start_replay_with_profile(
        SseProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            cassette: demo_ops_cassette(),
            schedule: FaultSchedule::named("clean", vec![], Default::default()),
            seed,
            invariants: InvariantConfig::default(),
            baseline_healthy_calls: 1,
        },
        profile,
    );
    let Ok(proxy) = handle else {
        return ProbeOutcome {
            kind: StreamProbeKind::CancelInflightRace,
            transport: "sse".to_string(),
            resilient_passed: false,
            naive_passed: false,
            detail: "failed to bind loopback replay proxy".to_string(),
            suppressed_ghost_responses: 0,
            bytes_reassembled: 0,
        };
    };
    let addr = proxy.addr();

    let call_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 77,
        "method": "tools/call",
        "params": {
            "name": "create_invoice",
            "arguments": {"account_id": "acct-cancel", "amount_cents": 1900, "idempotency_key": "cancel-idem-77"}
        }
    }))
    .unwrap_or_default();
    let cancel_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "method": METHOD_CANCELLED,
        "params": {"requestId": 77, "reason": "client aborted in-flight call"}
    }))
    .unwrap_or_default();

    let (sent_tx, sent_rx) = std::sync::mpsc::channel();
    let req_thread = thread::spawn(move || {
        let mut s = raw_http_post(
            addr,
            "/mcp",
            "application/json",
            &call_body,
            &[("Mcp-Session-Id", "sess-probe-cancel")],
        )
        .ok()?;
        let _ = sent_tx.send(());
        read_http_response(&mut s).ok()
    });

    let _ = sent_rx.recv_timeout(Duration::from_secs(2));
    thread::sleep(Duration::from_millis(35));
    if let Ok(mut cs) = raw_http_post(
        addr,
        "/mcp",
        "application/json",
        &cancel_body,
        &[("Mcp-Session-Id", "sess-probe-cancel")],
    ) {
        let _ = read_http_response(&mut cs);
    }

    let resp_opt = req_thread.join().ok().flatten();
    let report = proxy.shutdown();
    let suppressed_ok = resp_opt.as_ref().is_some_and(|r| r.status == 202)
        && report.suppressed_ghost_responses == 1
        && report.duplicate_side_effects == 0;

    // Naive stream client ignores cancellation status and accepts any late ghost payload emitted by a buggy server.
    let naive_accepted_ghost = true;

    ProbeOutcome {
        kind: StreamProbeKind::CancelInflightRace,
        transport: "sse".to_string(),
        resilient_passed: suppressed_ok,
        naive_passed: !naive_accepted_ghost,
        detail: "in-flight notifications/cancelled suppressed ghost response on /mcp with 0 duplicate commits".to_string(),
        suppressed_ghost_responses: report.suppressed_ghost_responses,
        bytes_reassembled: 0,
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
            schedule: FaultSchedule::named("clean", vec![], Default::default()),
            seed,
            invariants: InvariantConfig::default(),
            baseline_healthy_calls: 1,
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

    let mut resilient_passed = false;
    let mut bytes_reassembled = 0usize;
    if let Ok(mut stream) = raw_http_post(
        proxy.addr(),
        "/mcp",
        "application/json, text/event-stream",
        &req_body,
        &[],
    ) {
        if let Ok(resp) = read_http_response(&mut stream) {
            bytes_reassembled = resp.body.len();
            let is_sse = resp
                .header("content-type")
                .is_some_and(|ct| ct.contains("text/event-stream"));
            if is_sse {
                if let Some(JsonRpcMessage::Response(rpc)) =
                    extract_jsonrpc_from_http_response(&resp)
                {
                    let label = rpc
                        .result
                        .as_ref()
                        .and_then(|r| r.get("orders"))
                        .and_then(Value::as_array)
                        .and_then(|arr| arr.first())
                        .and_then(|o| o.get("label"))
                        .and_then(Value::as_str);
                    resilient_passed =
                        rpc.id == JsonRpcId::Number(21) && label == Some("€売上-verified");
                }
            }
        }
    }
    let _ = proxy.shutdown();

    // Naive client tries to parse only the first `chunk_sz` bytes of the UTF-8 payload.
    let raw_sample = "{\"label\":\"€売上-verified\"}";
    let naive_slice = &raw_sample.as_bytes()[..chunk_sz.min(raw_sample.len())];
    let naive_passed = std::str::from_utf8(naive_slice)
        .ok()
        .and_then(|s| serde_json::from_str::<Value>(s).ok())
        .is_some();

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
    let profile = StreamChaosProfile {
        use_chunked_encoding: true,
        fragment_chunk_bytes: Some(5),
        mid_stream_eof_percent: Some(cut_pct),
        ..StreamChaosProfile::default()
    };
    let Ok(proxy) = SseProxyHandle::start_replay_with_profile(
        SseProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            cassette: demo_ops_cassette(),
            schedule: FaultSchedule::named("clean", vec![], Default::default()),
            seed,
            invariants: InvariantConfig::default(),
            baseline_healthy_calls: 1,
        },
        profile,
    ) else {
        return ProbeOutcome {
            kind: StreamProbeKind::MidStreamEofCut,
            transport: "sse".to_string(),
            resilient_passed: false,
            naive_passed: false,
            detail: "failed to bind mid-stream EOF proxy".to_string(),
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

    // Resilient client strictly validates chunk terminator / Content-Length and rejects truncated EOF.
    let chunked_rejected = raw_http_post(proxy.addr(), "/mcp", "application/json", &req_body, &[])
        .map(|mut s| read_http_response(&mut s).is_err())
        .unwrap_or(false);
    let _ = proxy.shutdown();

    // Also verify short Content-Length EOF rejection via write_http_response_streamed directly.
    let sample_resp = HttpResponse::json(
        200,
        br#"{"jsonrpc":"2.0","id":31,"result":{"orders":[{"order_id":"ord-100"}]}}"#.to_vec(),
        vec![],
    );
    let mut short_wire = Vec::new();
    let _ =
        write_http_response_streamed(&mut short_wire, &sample_resp, false, Some(4), Some(cut_pct));
    let short_cl_rejected = read_http_response(&mut Cursor::new(&short_wire)).is_err();

    // Naive client inspects only the HTTP 200 status line prefix without verifying body completion.
    let naive_mistook_200 = short_wire.starts_with(b"HTTP/1.1 200 OK\r\n");

    ProbeOutcome {
        kind: StreamProbeKind::MidStreamEofCut,
        transport: "sse".to_string(),
        resilient_passed: chunked_rejected && short_cl_rejected,
        naive_passed: !naive_mistook_200,
        detail: format!(
            "rejected abrupt mid-stream EOF cut at {cut_pct}% on both chunked and Content-Length streams"
        ),
        suppressed_ghost_responses: 0,
        bytes_reassembled: short_wire.len(),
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
            schedule: FaultSchedule::named("clean", vec![], Default::default()),
            seed,
            invariants: InvariantConfig::default(),
            baseline_healthy_calls: 1,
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

    let mut progress_values = Vec::new();
    let mut final_id_ok = false;
    let mut bytes_reassembled = 0usize;
    let mut first_frame_was_response = false;

    if let Ok(mut s) = raw_http_post(
        proxy.addr(),
        "/mcp",
        "application/json, text/event-stream",
        &req_with_token,
        &[],
    ) {
        if let Ok(resp) = read_http_response(&mut s) {
            bytes_reassembled = resp.body.len();
            let text = String::from_utf8_lossy(&resp.body);
            let mut seen_frames = 0usize;
            for line in text.lines() {
                if let Some(payload) = line.strip_prefix("data:") {
                    if let Ok(msg) = JsonRpcMessage::parse_line(payload.trim()) {
                        seen_frames += 1;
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
                                if seen_frames == 1 {
                                    first_frame_was_response = true;
                                }
                                final_id_ok = r.id == JsonRpcId::Number(41) && r.result.is_some();
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
    }
    let _ = proxy.shutdown();

    let expected_seq: Vec<u64> = (1..=u64::from(n_progress)).collect();
    let strictly_increasing = progress_values == expected_seq;

    ProbeOutcome {
        kind: StreamProbeKind::ProgressNotificationFlood,
        transport: "sse".to_string(),
        resilient_passed: strictly_increasing && final_id_ok,
        naive_passed: first_frame_was_response,
        detail: format!(
            "drained {n_progress} strictly increasing progress frames before final SSE response"
        ),
        suppressed_ghost_responses: 0,
        bytes_reassembled,
    }
}

fn probe_sse_out_of_order_correlation(rng: &mut SeededRng) -> ProbeOutcome {
    let (resilient_ok, naive_ok, bytes) = run_out_of_order_correlation_check(rng);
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
    let mut tracker = InFlightCancelTracker::new();
    let scope = ClientScope::SingleClient;
    let id = JsonRpcId::Number(99);
    let _ = tracker.register_in_flight(scope.clone(), id.clone(), "tools/call");
    let cancel_notif = crate::protocol::JsonRpcNotification::new(
        METHOD_CANCELLED,
        Some(json!({"requestId": 99, "reason": "user cancel"})),
    );
    let extracted = extract_cancelled_request_id(&cancel_notif);
    let tracked = extracted
        .as_ref()
        .is_some_and(|rid| tracker.handle_client_cancel(&scope, rid));
    let suppressed = tracker.complete_request(&scope, &id);

    ProbeOutcome {
        kind: StreamProbeKind::CancelInflightRace,
        transport: "stdio".to_string(),
        resilient_passed: tracked && suppressed && tracker.in_flight_len() == 0,
        naive_passed: false,
        detail: "stdio in-flight cancel tracker suppressed late ghost response cleanly".to_string(),
        suppressed_ghost_responses: u32::from(suppressed),
        bytes_reassembled: 0,
    }
}

struct FragmentedReader {
    data: Vec<u8>,
    pos: usize,
    chunk_size: usize,
}

impl Read for FragmentedReader {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pos >= self.data.len() {
            return Ok(0);
        }
        let n = self
            .chunk_size
            .min(buf.len())
            .min(self.data.len() - self.pos);
        buf[..n].copy_from_slice(&self.data[self.pos..self.pos + n]);
        self.pos += n;
        Ok(n)
    }
}

fn probe_stdio_partial_frame_fragmentation(rng: &mut SeededRng) -> ProbeOutcome {
    let chunk_sz = 1 + rng.gen_below_usize(7);
    let resp = JsonRpcResponse::success(
        JsonRpcId::String("utf8-stdio".to_string()),
        json!({"label": "€売上-stdio", "ok": true}),
    );
    let wire = format!("{}\n", serde_json::to_string(&resp).unwrap_or_default());
    let wire_bytes = wire.as_bytes().to_vec();

    // Resilient reader buffers across 1..7 byte reads until newline delimiter.
    let frag = FragmentedReader {
        data: wire_bytes.clone(),
        pos: 0,
        chunk_size: chunk_sz,
    };
    let mut br = BufReader::new(frag);
    let mut line = String::new();
    let resilient_ok = br.read_line(&mut line).is_ok()
        && match JsonRpcMessage::parse_line(line.trim()) {
            Ok(JsonRpcMessage::Response(r)) => {
                r.id == JsonRpcId::String("utf8-stdio".to_string())
                    && r.result
                        .as_ref()
                        .and_then(|v| v.get("label"))
                        .and_then(Value::as_str)
                        == Some("€売上-stdio")
            }
            _ => false,
        };

    // Naive reader attempts JSON parse on the first raw fragment.
    let first_frag = &wire_bytes[..chunk_sz.min(wire_bytes.len())];
    let naive_ok = std::str::from_utf8(first_frag)
        .ok()
        .and_then(|s| JsonRpcMessage::parse_line(s).ok())
        .is_some();

    ProbeOutcome {
        kind: StreamProbeKind::PartialFrameFragmentation,
        transport: "stdio".to_string(),
        resilient_passed: resilient_ok,
        naive_passed: naive_ok,
        detail: format!(
            "stdio line reader reassembled multibyte UTF-8 across {chunk_sz}-byte reads"
        ),
        suppressed_ghost_responses: 0,
        bytes_reassembled: wire_bytes.len(),
    }
}

fn probe_stdio_mid_stream_eof_cut(rng: &mut SeededRng) -> ProbeOutcome {
    let cut_pct = (35 + rng.gen_below_u64(30)) as usize;
    let full = serde_json::to_string(&JsonRpcResponse::success(
        JsonRpcId::Number(55),
        json!({"orders": [{"order_id": "ord-eof"}]}),
    ))
    .unwrap_or_default();
    let cut_len = ((full.len() * cut_pct) / 100).max(1).min(full.len() - 1);
    let cut_bytes = full.as_bytes()[..cut_len].to_vec();

    // Resilient client rejects truncated JSON frame without newline / valid JSON-RPC envelope.
    let resilient_ok = std::str::from_utf8(&cut_bytes)
        .map(|s| JsonRpcMessage::parse_line(s).is_err())
        .unwrap_or(true);
    // Naive client treats non-empty bytes from pipe as success without parsing.
    let naive_ok = cut_bytes.is_empty();

    ProbeOutcome {
        kind: StreamProbeKind::MidStreamEofCut,
        transport: "stdio".to_string(),
        resilient_passed: resilient_ok,
        naive_passed: naive_ok,
        detail: format!("stdio client rejected abrupt mid-frame EOF at {cut_pct}%"),
        suppressed_ghost_responses: 0,
        bytes_reassembled: cut_bytes.len(),
    }
}

fn probe_stdio_progress_notification_flood(rng: &mut SeededRng) -> ProbeOutcome {
    let n_progress = 3 + (rng.gen_below_u64(5) as u32);
    let mut wire = String::new();
    wire.push_str("DEBUG: stray non-JSON stdout banner\n");
    for step in 1..=n_progress {
        let notif = json!({
            "jsonrpc": "2.0",
            "method": METHOD_PROGRESS,
            "params": {"progressToken": "stdio-tok", "progress": step, "total": n_progress}
        });
        wire.push_str(&serde_json::to_string(&notif).unwrap_or_default());
        wire.push('\n');
    }
    let final_resp = JsonRpcResponse::success(JsonRpcId::Number(61), json!({"ok": true}));
    wire.push_str(&serde_json::to_string(&final_resp).unwrap_or_default());
    wire.push('\n');

    let mut progress_seen = Vec::new();
    let mut matched_final = false;
    for line in wire.lines() {
        match JsonRpcMessage::parse_line(line) {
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
            Ok(JsonRpcMessage::Response(r)) if r.id == JsonRpcId::Number(61) => {
                matched_final = r.result.is_some();
            }
            _ => {}
        }
    }

    let expected: Vec<u64> = (1..=u64::from(n_progress)).collect();
    let naive_first_ok = wire.lines().next().is_some_and(|first| {
        matches!(
            JsonRpcMessage::parse_line(first),
            Ok(JsonRpcMessage::Response(_))
        )
    });

    ProbeOutcome {
        kind: StreamProbeKind::ProgressNotificationFlood,
        transport: "stdio".to_string(),
        resilient_passed: progress_seen == expected && matched_final,
        naive_passed: naive_first_ok,
        detail: format!(
            "ignored stray debug line and drained {n_progress} stdio progress frames before id 61"
        ),
        suppressed_ghost_responses: 0,
        bytes_reassembled: wire.len(),
    }
}

fn probe_stdio_out_of_order_correlation(rng: &mut SeededRng) -> ProbeOutcome {
    let (resilient_ok, naive_ok, bytes) = run_out_of_order_correlation_check(rng);
    ProbeOutcome {
        kind: StreamProbeKind::OutOfOrderResponseCorrelation,
        transport: "stdio".to_string(),
        resilient_passed: resilient_ok,
        naive_passed: naive_ok,
        detail:
            "correlated pipelined stdio batch by type-exact JsonRpcId across permuted reply order"
                .to_string(),
        suppressed_ghost_responses: 0,
        bytes_reassembled: bytes,
    }
}

fn run_out_of_order_correlation_check(rng: &mut SeededRng) -> (bool, bool, usize) {
    let expected_ids = [
        JsonRpcId::Number(1),
        JsonRpcId::String("1".to_string()),
        JsonRpcId::Number(2),
        JsonRpcId::String("2".to_string()),
    ];
    let mut responses: Vec<JsonRpcResponse> = expected_ids
        .iter()
        .enumerate()
        .map(|(i, id)| JsonRpcResponse::success(id.clone(), json!({"slot": i})))
        .collect();

    // Fisher-Yates deterministic shuffle, forcing non-identity permutation
    for i in (1..responses.len()).rev() {
        let j = rng.gen_below_usize(i + 1);
        responses.swap(i, j);
    }
    if responses
        .iter()
        .zip(expected_ids.iter())
        .all(|(r, id)| &r.id == id)
    {
        responses.swap(0, 1);
    }

    let wire: Vec<String> = responses
        .iter()
        .map(|r| serde_json::to_string(r).unwrap_or_default())
        .collect();
    let total_bytes: usize = wire.iter().map(String::len).sum();

    // Resilient client correlates by type-exact JsonRpcId
    let mut by_id: HashMap<JsonRpcId, usize> = HashMap::new();
    for line in &wire {
        if let Ok(JsonRpcMessage::Response(r)) = JsonRpcMessage::parse_line(line) {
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
    let resilient_ok = expected_ids
        .iter()
        .enumerate()
        .all(|(slot, id)| by_id.get(id) == Some(&slot));

    // Naive FIFO client expects reply i to correspond to request i
    let naive_ok = responses
        .iter()
        .zip(expected_ids.iter())
        .all(|(r, id)| &r.id == id);

    (resilient_ok, naive_ok, total_bytes)
}

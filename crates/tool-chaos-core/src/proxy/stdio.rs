//! Hardened MCP `stdio` interposing proxy (`record`, `proxy`, `replay`) built on
//! `std::process` and `std::io` with zero external async runtime crates.
//!
//! Features:
//! - Bounded line reads (`Read::take(MAX_STDIO_LINE_BYTES + 1)`)
//! - Detached bidirectional reader threads for BOTH `client_in` and `upstream stdout`
//!   (supports server-to-client `sampling/createMessage` / `roots/list` / elicitation during
//!   in-flight calls AND never hangs on upstream EOF, `eof_drop`, or early `?` error returns)
//! - Exact JSON-RPC `id` matching, strict JSON-RPC filtering of stray upstream debug stdout
//!   lines (both idle and in-flight), per-request `-32054` / 504 timeouts with late-reply dedup
//! - Atomic two-phase `ChaosSession` interposition
//! - Zero shell interpolation (`Command::new`) + graceful-then-forced RAII [`ChildGuard`]

use crate::cassette::{Cassette, CassetteRecorder};
use crate::fault::FaultSchedule;
use crate::invariants::InvariantConfig;
use crate::metrics::SessionReport;
use crate::protocol::{
    extract_cancelled_request_id, JsonRpcError, JsonRpcId, JsonRpcMessage, JsonRpcRequest,
    JsonRpcResponse, McpErrorCode,
};
use crate::proxy::{ClientScope, InFlightCancelTracker, ProxyError, MAX_STDIO_LINE_BYTES};
use crate::session::{ChaosSession, LiveCallPlan, SessionDispatch};
use serde_json::{json, Value};
use std::collections::{HashSet, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};
use std::thread;
use std::time::{Duration, Instant};

const UPSTREAM_READ_TIMEOUT: Duration = Duration::from_secs(30);
const PIPE_CHANNEL_BOUND: usize = 128;
const MAX_TIMED_OUT_IDS: usize = 1024;
const MAX_QUEUED_CLIENT_LINES: usize = 4096;

/// Reads a single `\n`-terminated UTF-8 line while enforcing a strict `max_bytes` ceiling
/// *before* allocation grows unboundedly.
pub fn read_bounded_line<R: BufRead>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<Option<String>, ProxyError> {
    let mut buf = Vec::new();
    let mut limited = reader.take((max_bytes as u64).saturating_add(1));
    let n = limited.read_until(b'\n', &mut buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.len() > max_bytes {
        return Err(ProxyError::FrameTooLarge(max_bytes));
    }
    while buf.last().is_some_and(|&b| b == b'\n' || b == b'\r') {
        buf.pop();
    }
    let s =
        String::from_utf8(buf).map_err(|e| ProxyError::Protocol(format!("invalid utf-8: {e}")))?;
    Ok(Some(s))
}

/// RAII guard ensuring spawned upstream MCP child processes exit gracefully after stdin EOF
/// (200 ms grace window on clean shutdown) and are killed and reaped on ANY exit or `?` error path.
struct ChildGuard {
    child: Child,
}

impl ChildGuard {
    fn spawn(argv: &[String]) -> Result<Self, ProxyError> {
        let Some((prog, rest)) = argv.split_first() else {
            return Err(ProxyError::Upstream(
                "upstream command cannot be empty".to_string(),
            ));
        };
        let child = Command::new(prog)
            .args(rest)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::inherit())
            .spawn()
            .map_err(|e| ProxyError::Upstream(format!("failed to spawn `{prog}`: {e}")))?;
        Ok(Self { child })
    }

    fn shutdown_graceful(mut self) {
        let deadline = Instant::now() + Duration::from_millis(200);
        while Instant::now() < deadline {
            if let Ok(Some(_)) = self.child.try_wait() {
                return;
            }
            thread::sleep(Duration::from_millis(10));
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Drop for ChildGuard {
    fn drop(&mut self) {
        if let Ok(Some(_)) = self.child.try_wait() {
            return;
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn spawn_client_reader<R: BufRead + Send + 'static>(
    mut client_in: R,
) -> Receiver<Result<String, ProxyError>> {
    let (tx, rx) = mpsc::sync_channel(PIPE_CHANNEL_BOUND);
    let _ = thread::Builder::new()
        .name("tcs-stdio-client-in".to_string())
        .spawn(move || loop {
            match read_bounded_line(&mut client_in, MAX_STDIO_LINE_BYTES) {
                Ok(Some(line)) => {
                    if tx.send(Ok(line)).is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(e) => {
                    let _ = tx.send(Err(e));
                    break;
                }
            }
        });
    rx
}

fn spawn_upstream_reader<R: Read + Send + 'static>(
    up_out: R,
) -> Receiver<Result<String, ProxyError>> {
    let (tx, rx) = mpsc::sync_channel(PIPE_CHANNEL_BOUND);
    let _ = thread::Builder::new()
        .name("tcs-stdio-up-out".to_string())
        .spawn(move || {
            let mut br = BufReader::new(up_out);
            loop {
                match read_bounded_line(&mut br, MAX_STDIO_LINE_BYTES) {
                    Ok(Some(line)) => {
                        if tx.send(Ok(line)).is_err() {
                            break;
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        let _ = tx.send(Err(e));
                        break;
                    }
                }
            }
        });
    rx
}

enum UpstreamWait {
    Matched(String, JsonRpcResponse),
    TimedOut,
    Eof,
}

struct BidirectionalRelay<'a, WClient: Write, WUp: Write> {
    client_rx: &'a Receiver<Result<String, ProxyError>>,
    up_rx: &'a Receiver<Result<String, ProxyError>>,
    up_in: &'a mut WUp,
    client_out: &'a mut WClient,
    queued_client_lines: VecDeque<String>,
    queued_registered_ids: HashSet<JsonRpcId>,
    timed_out_ids: HashSet<JsonRpcId>,
    timed_out_order: VecDeque<JsonRpcId>,
    cancel_tracker: InFlightCancelTracker,
    client_eof: bool,
    upstream_eof: bool,
}

impl<WClient: Write, WUp: Write> BidirectionalRelay<'_, WClient, WUp> {
    fn record_timed_out_id(&mut self, id: JsonRpcId) {
        if self.timed_out_ids.insert(id.clone()) {
            self.timed_out_order.push_back(id);
            while self.timed_out_ids.len() > MAX_TIMED_OUT_IDS {
                if let Some(oldest) = self.timed_out_order.pop_front() {
                    self.timed_out_ids.remove(&oldest);
                } else {
                    break;
                }
            }
        }
    }
    /// Pulls the next client line while draining and strictly filtering unsolicited upstream frames.
    /// Exits cleanly with `Ok(None)` if upstream exits while idle.
    fn next_client_line(&mut self) -> Result<Option<String>, ProxyError> {
        if let Some(line) = self.queued_client_lines.pop_front() {
            return Ok(Some(line));
        }
        if self.client_eof || self.upstream_eof {
            return Ok(None);
        }
        loop {
            self.drain_ready_upstream()?;
            if self.upstream_eof {
                return Ok(None);
            }
            match self.client_rx.recv_timeout(Duration::from_millis(5)) {
                Ok(Ok(line)) => return Ok(Some(line)),
                Ok(Err(e)) => return Err(e),
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    self.client_eof = true;
                    return Ok(None);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
    }

    /// Drains ready upstream lines, forwarding ONLY valid JSON-RPC 2.0 messages (filtering stray
    /// non-JSON debug prints to stderr and dropping stale late responses for timed-out IDs).
    fn drain_ready_upstream(&mut self) -> Result<(), ProxyError> {
        loop {
            match self.up_rx.try_recv() {
                Ok(Ok(line)) => {
                    if line.trim().is_empty() {
                        continue;
                    }
                    match JsonRpcMessage::parse_line(&line) {
                        Ok(JsonRpcMessage::Response(resp))
                            if self.timed_out_ids.remove(&resp.id) =>
                        {
                            eprintln!(
                                "tool-chaos-sim: dropped late upstream response for timed-out id {:?}",
                                resp.id
                            );
                        }
                        Ok(JsonRpcMessage::Notification(_))
                        | Ok(JsonRpcMessage::Request(_))
                        | Ok(JsonRpcMessage::Response(_)) => {
                            writeln!(self.client_out, "{line}")?;
                            self.client_out.flush()?;
                        }
                        Err(parse_err) => {
                            eprintln!(
                                "tool-chaos-sim: ignored non-JSON-RPC line from upstream stdout: {parse_err}"
                            );
                        }
                    }
                }
                Ok(Err(e)) => return Err(e),
                Err(mpsc::TryRecvError::Empty) => break,
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.upstream_eof = true;
                    break;
                }
            }
        }
        Ok(())
    }

    /// Flushes any queued `notifications/cancelled` targeting `request_id` right after `request_id`
    /// has been written to `up_in`, preserving client ordering (never sending a cancel ahead of its
    /// target request) while delivering cancellations promptly to the upstream server.
    fn flush_queued_cancels_for(&mut self, request_id: &JsonRpcId) -> Result<(), ProxyError> {
        let mut remaining = VecDeque::with_capacity(self.queued_client_lines.len());
        let mut matching = Vec::new();
        while let Some(line) = self.queued_client_lines.pop_front() {
            let is_match = matches!(
                JsonRpcMessage::parse_line(&line),
                Ok(JsonRpcMessage::Notification(ref notif))
                    if extract_cancelled_request_id(notif).as_ref() == Some(request_id)
            );
            if is_match {
                matching.push(line);
            } else {
                remaining.push_back(line);
            }
        }
        self.queued_client_lines = remaining;
        for cancel_line in matching {
            writeln!(self.up_in, "{cancel_line}")?;
            self.up_in.flush()?;
        }
        Ok(())
    }

    /// Waits for the upstream `JsonRpcResponse` whose `id == expected_id`, while concurrently:
    /// - forwarding valid upstream notifications & server->client requests (`sampling/createMessage`,
    ///   `roots/list`, elicitation) immediately to `client_out`
    /// - reading `client_rx` so client `JsonRpcMessage::Response` replies reach `up_in` without deadlocking
    /// - tracking queued pipelined client requests as pending/in-flight so cancellations for queued
    ///   requests are recorded accurately and never reordered ahead of their target request
    /// - filtering stray non-JSON debug lines and stale late responses for timed-out IDs
    fn wait_for_response(
        &mut self,
        expected_id: &JsonRpcId,
        timeout: Duration,
    ) -> Result<UpstreamWait, ProxyError> {
        let deadline = Instant::now() + timeout;
        loop {
            if !self.client_eof {
                loop {
                    match self.client_rx.try_recv() {
                        Ok(Ok(cline)) => {
                            if cline.trim().is_empty() {
                                continue;
                            }
                            match JsonRpcMessage::parse_line(&cline) {
                                Ok(JsonRpcMessage::Notification(notif)) => {
                                    if let Some(req_id) = extract_cancelled_request_id(&notif) {
                                        let _ = self.cancel_tracker.handle_client_cancel(
                                            &ClientScope::SingleClient,
                                            &req_id,
                                        );
                                        if self.queued_registered_ids.contains(&req_id) {
                                            if self.queued_client_lines.len()
                                                >= MAX_QUEUED_CLIENT_LINES
                                            {
                                                return Err(ProxyError::Protocol(format!(
                                                    "maximum queued pipelined client messages ({MAX_QUEUED_CLIENT_LINES}) exceeded"
                                                )));
                                            }
                                            // Keep cancel ordered behind its still-queued request.
                                            self.queued_client_lines.push_back(cline);
                                            continue;
                                        }
                                    } else if !self.queued_client_lines.is_empty() {
                                        if self.queued_client_lines.len() >= MAX_QUEUED_CLIENT_LINES
                                        {
                                            return Err(ProxyError::Protocol(format!(
                                                "maximum queued pipelined client messages ({MAX_QUEUED_CLIENT_LINES}) exceeded"
                                            )));
                                        }
                                        // Preserve client ordering relative to queued requests.
                                        self.queued_client_lines.push_back(cline);
                                        continue;
                                    }
                                    writeln!(self.up_in, "{cline}")?;
                                    self.up_in.flush()?;
                                }
                                Ok(JsonRpcMessage::Response(_)) => {
                                    writeln!(self.up_in, "{cline}")?;
                                    self.up_in.flush()?;
                                }
                                Ok(JsonRpcMessage::Request(queued_req)) => {
                                    let clean_queued = strip_internal_chaos_params(&queued_req);
                                    if self.queued_client_lines.len() >= MAX_QUEUED_CLIENT_LINES {
                                        let err_resp = JsonRpcResponse::error(
                                            clean_queued.id,
                                            JsonRpcError::new(
                                                McpErrorCode::INTERNAL_ERROR,
                                                format!(
                                                    "maximum queued pipelined client messages ({MAX_QUEUED_CLIENT_LINES}) reached"
                                                ),
                                                Some(json!({"status": 503})),
                                            ),
                                        );
                                        writeln!(
                                            self.client_out,
                                            "{}",
                                            serde_json::to_string(&err_resp)
                                                .map_err(|e| ProxyError::Protocol(e.to_string()))?
                                        )?;
                                        self.client_out.flush()?;
                                        continue;
                                    }
                                    if self
                                        .cancel_tracker
                                        .register_in_flight(
                                            ClientScope::SingleClient,
                                            clean_queued.id.clone(),
                                            clean_queued.method.clone(),
                                        )
                                        .is_err()
                                    {
                                        let err_resp = JsonRpcResponse::error(
                                            clean_queued.id,
                                            JsonRpcError::new(
                                                McpErrorCode::INTERNAL_ERROR,
                                                "maximum concurrent in-flight requests (1024) reached",
                                                Some(json!({"status": 503})),
                                            ),
                                        );
                                        writeln!(
                                            self.client_out,
                                            "{}",
                                            serde_json::to_string(&err_resp)
                                                .map_err(|e| ProxyError::Protocol(e.to_string()))?
                                        )?;
                                        self.client_out.flush()?;
                                        continue;
                                    }
                                    self.queued_registered_ids.insert(clean_queued.id);
                                    self.queued_client_lines.push_back(cline);
                                }
                                Err(err) => {
                                    write_parse_error(self.client_out, &err.to_string())?;
                                }
                            }
                        }
                        Ok(Err(e)) => return Err(e),
                        Err(mpsc::TryRecvError::Empty) => break,
                        Err(mpsc::TryRecvError::Disconnected) => {
                            self.client_eof = true;
                            break;
                        }
                    }
                }
            }

            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                self.record_timed_out_id(expected_id.clone());
                return Ok(UpstreamWait::TimedOut);
            }
            let poll = remaining.min(Duration::from_millis(5));

            match self.up_rx.recv_timeout(poll) {
                Ok(Ok(line)) => {
                    if line.trim().is_empty() {
                        continue;
                    }
                    match JsonRpcMessage::parse_line(&line) {
                        // Drop stale late replies to timed-out IDs BEFORE matching expected_id
                        // so even a reused client ID never receives an earlier timed-out reply.
                        Ok(JsonRpcMessage::Response(resp))
                            if self.timed_out_ids.remove(&resp.id) =>
                        {
                            eprintln!(
                                "tool-chaos-sim: dropped late upstream response for timed-out id {:?}",
                                resp.id
                            );
                        }
                        Ok(JsonRpcMessage::Response(resp)) if resp.id == *expected_id => {
                            return Ok(UpstreamWait::Matched(line, resp));
                        }
                        Ok(JsonRpcMessage::Notification(_))
                        | Ok(JsonRpcMessage::Request(_))
                        | Ok(JsonRpcMessage::Response(_)) => {
                            writeln!(self.client_out, "{line}")?;
                            self.client_out.flush()?;
                        }
                        Err(parse_err) => {
                            eprintln!(
                                "tool-chaos-sim: ignored non-JSON-RPC line from upstream stdout: {parse_err}"
                            );
                        }
                    }
                }
                Ok(Err(e)) => return Err(e),
                Err(mpsc::RecvTimeoutError::Disconnected) => {
                    self.upstream_eof = true;
                    return Ok(UpstreamWait::Eof);
                }
                Err(mpsc::RecvTimeoutError::Timeout) => {}
            }
        }
    }
}

/// Runs an offline `$0` MCP `stdio` replay server backed by `session`.
pub fn run_stdio_replay<R: BufRead, W: Write>(
    reader: &mut R,
    writer: &mut W,
    session: &mut ChaosSession,
    report_out: Option<&Path>,
    enforce_invariants: bool,
) -> Result<SessionReport, ProxyError> {
    let started = Instant::now();
    let mut cancel_tracker = InFlightCancelTracker::new();

    while let Some(line) = read_bounded_line(reader, MAX_STDIO_LINE_BYTES)? {
        if line.trim().is_empty() {
            continue;
        }
        let msg = match JsonRpcMessage::parse_line(&line) {
            Ok(m) => m,
            Err(err) => {
                write_parse_error(writer, &err.to_string())?;
                continue;
            }
        };

        match msg {
            JsonRpcMessage::Notification(notif) => {
                if let Some(req_id) = extract_cancelled_request_id(&notif) {
                    // Only currently in-flight IDs can be cancelled; unknown/completed/initialize
                    // IDs are ignored and never poison future requests.
                    let _ =
                        cancel_tracker.handle_client_cancel(&ClientScope::SingleClient, &req_id);
                }
            }
            JsonRpcMessage::Response(_) => {}
            JsonRpcMessage::Request(req) => {
                let now_ms = extract_virtual_time_ms(&req).unwrap_or_else(|| {
                    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
                });
                let clean_req = strip_internal_chaos_params(&req);
                if cancel_tracker
                    .register_in_flight(
                        ClientScope::SingleClient,
                        clean_req.id.clone(),
                        clean_req.method.clone(),
                    )
                    .is_err()
                {
                    let err_resp = JsonRpcResponse::error(
                        clean_req.id,
                        JsonRpcError::new(
                            McpErrorCode::INTERNAL_ERROR,
                            "maximum concurrent in-flight requests (1024) reached",
                            Some(json!({"status": 503})),
                        ),
                    );
                    writeln!(
                        writer,
                        "{}",
                        serde_json::to_string(&err_resp)
                            .map_err(|e| ProxyError::Protocol(e.to_string()))?
                    )?;
                    writer.flush()?;
                    continue;
                }
                let dispatch = session.handle_request(&clean_req, now_ms);
                let was_cancelled =
                    cancel_tracker.complete_request(&ClientScope::SingleClient, &clean_req.id);
                if was_cancelled {
                    session.record_suppressed_ghost_response();
                    continue;
                }
                match dispatch {
                    SessionDispatch::JsonRpc { response, .. } => {
                        writeln!(
                            writer,
                            "{}",
                            serde_json::to_string(&response)
                                .map_err(|e| ProxyError::Protocol(e.to_string()))?
                        )?;
                        writer.flush()?;
                    }
                    SessionDispatch::TruncatedRaw {
                        raw_payload,
                        eof_drop,
                        ..
                    } => {
                        if eof_drop {
                            writer.write_all(raw_payload.as_bytes())?;
                            writer.flush()?;
                            break;
                        }
                        writeln!(writer, "{raw_payload}")?;
                        writer.flush()?;
                    }
                }
            }
        }
    }

    let report = session.build_session_report();
    if let Some(path) = report_out {
        write_report_file(path, &report)?;
    }
    if enforce_invariants && !report.passed {
        return Err(ProxyError::InvariantViolation(report.violations.len()));
    }
    Ok(report)
}

/// Records an upstream MCP `stdio` server's schemas and tool interactions into a Cassette v1 file,
/// preserving exact JSON-RPC `id` correlation and bidirectional server-to-client request handling
/// (`sampling/createMessage`, `roots/list`, elicitation) during in-flight calls without hanging on
/// upstream exit or early errors.
pub fn run_stdio_record<R: BufRead + Send + 'static, W: Write>(
    client_in: R,
    client_out: &mut W,
    upstream_cmd: &[String],
    cassette_out: &Path,
) -> Result<Cassette, ProxyError> {
    let mut guard = ChildGuard::spawn(upstream_cmd)?;
    let mut up_in = guard
        .child
        .stdin
        .take()
        .ok_or_else(|| ProxyError::Upstream("upstream stdin unavailable".to_string()))?;
    let up_out = guard
        .child
        .stdout
        .take()
        .ok_or_else(|| ProxyError::Upstream("upstream stdout unavailable".to_string()))?;

    let client_rx = spawn_client_reader(client_in);
    let up_rx = spawn_upstream_reader(up_out);
    let mut recorder = CassetteRecorder::new("stdio");

    {
        let mut relay = BidirectionalRelay {
            client_rx: &client_rx,
            up_rx: &up_rx,
            up_in: &mut up_in,
            client_out,
            queued_client_lines: VecDeque::new(),
            queued_registered_ids: HashSet::new(),
            timed_out_ids: HashSet::new(),
            timed_out_order: VecDeque::new(),
            cancel_tracker: InFlightCancelTracker::new(),
            client_eof: false,
            upstream_eof: false,
        };

        while let Some(line) = relay.next_client_line()? {
            if line.trim().is_empty() {
                continue;
            }
            let msg = match JsonRpcMessage::parse_line(&line) {
                Ok(m) => m,
                Err(err) => {
                    write_parse_error(relay.client_out, &err.to_string())?;
                    continue;
                }
            };

            match msg {
                JsonRpcMessage::Notification(notif) => {
                    if let Some(req_id) = extract_cancelled_request_id(&notif) {
                        let _ = relay
                            .cancel_tracker
                            .handle_client_cancel(&ClientScope::SingleClient, &req_id);
                    }
                    if writeln!(relay.up_in, "{line}").is_err() || relay.up_in.flush().is_err() {
                        break;
                    }
                    relay.drain_ready_upstream()?;
                }
                JsonRpcMessage::Response(_) => {
                    if writeln!(relay.up_in, "{line}").is_err() || relay.up_in.flush().is_err() {
                        break;
                    }
                    relay.drain_ready_upstream()?;
                }
                JsonRpcMessage::Request(req) => {
                    let clean_req = strip_internal_chaos_params(&req);
                    let was_pre_registered = relay.queued_registered_ids.remove(&clean_req.id);
                    if !was_pre_registered
                        && relay
                            .cancel_tracker
                            .register_in_flight(
                                ClientScope::SingleClient,
                                clean_req.id.clone(),
                                clean_req.method.clone(),
                            )
                            .is_err()
                    {
                        let err_resp = JsonRpcResponse::error(
                            clean_req.id,
                            JsonRpcError::new(
                                McpErrorCode::INTERNAL_ERROR,
                                "maximum concurrent in-flight requests (1024) reached",
                                Some(json!({"status": 503})),
                            ),
                        );
                        writeln!(
                            relay.client_out,
                            "{}",
                            serde_json::to_string(&err_resp)
                                .map_err(|e| ProxyError::Protocol(e.to_string()))?
                        )?;
                        relay.client_out.flush()?;
                        continue;
                    }
                    let clean_line = serde_json::to_string(&clean_req)
                        .map_err(|e| ProxyError::Protocol(e.to_string()))?;
                    if writeln!(relay.up_in, "{clean_line}").is_err()
                        || relay.up_in.flush().is_err()
                    {
                        let _ = relay
                            .cancel_tracker
                            .complete_request(&ClientScope::SingleClient, &clean_req.id);
                        break;
                    }
                    let _ = relay.flush_queued_cancels_for(&clean_req.id);

                    match relay.wait_for_response(&clean_req.id, UPSTREAM_READ_TIMEOUT)? {
                        UpstreamWait::Matched(resp_line, resp) => {
                            let was_cancelled = relay
                                .cancel_tracker
                                .complete_request(&ClientScope::SingleClient, &clean_req.id);
                            if !was_cancelled {
                                record_pair(&mut recorder, &clean_req, &resp);
                                writeln!(relay.client_out, "{resp_line}")?;
                                relay.client_out.flush()?;
                            }
                        }
                        UpstreamWait::TimedOut => {
                            let _ = relay
                                .cancel_tracker
                                .complete_request(&ClientScope::SingleClient, &clean_req.id);
                            let err_resp = JsonRpcResponse::error(
                                clean_req.id,
                                JsonRpcError::new(
                                    McpErrorCode::GATEWAY_TIMEOUT,
                                    "upstream timed out waiting for JSON-RPC response",
                                    Some(json!({"status": 504})),
                                ),
                            );
                            writeln!(
                                relay.client_out,
                                "{}",
                                serde_json::to_string(&err_resp)
                                    .map_err(|e| ProxyError::Protocol(e.to_string()))?
                            )?;
                            relay.client_out.flush()?;
                        }
                        UpstreamWait::Eof => {
                            let _ = relay
                                .cancel_tracker
                                .complete_request(&ClientScope::SingleClient, &clean_req.id);
                            break;
                        }
                    }
                }
            }
        }

        let _ = relay.drain_ready_upstream();
    }

    drop(up_in);
    guard.shutdown_graceful();

    let cassette = recorder.finish();
    cassette.save_to_path(cassette_out)?;
    Ok(cassette)
}

/// Configuration for live interposing `stdio` fault-injection proxy mode.
pub struct StdioProxyOptions<'a> {
    /// Upstream MCP server argv (spawned without shell interpolation).
    pub upstream_cmd: &'a [String],
    /// Fault schedule to interpose.
    pub schedule: FaultSchedule,
    /// Deterministic PRNG seed.
    pub seed: u64,
    /// Invariant thresholds.
    pub invariants: InvariantConfig,
    /// Baseline healthy tool calls for retry-amplification checks.
    pub baseline_healthy_calls: u32,
    /// Optional path to save recorded cassette.
    pub cassette_out: Option<&'a Path>,
    /// Optional path to save session telemetry report.
    pub report_out: Option<&'a Path>,
    /// Exit with error if any invariant fails.
    pub enforce_invariants: bool,
}

/// Runs a live interposing MCP `stdio` proxy combining upstream forwarding, optional cassette
/// recording, atomic two-phase seeded fault injection, bidirectional server->client request
/// support during in-flight calls, and real-time invariant enforcement.
pub fn run_stdio_proxy<R: BufRead + Send + 'static, W: Write>(
    client_in: R,
    client_out: &mut W,
    opts: StdioProxyOptions<'_>,
) -> Result<SessionReport, ProxyError> {
    run_stdio_proxy_with_timeout(client_in, client_out, opts, UPSTREAM_READ_TIMEOUT)
}

/// Internal configuration for [`run_stdio_proxy_over_streams`].
pub(crate) struct StdioStreamConfig<'a> {
    pub schedule: FaultSchedule,
    pub seed: u64,
    pub invariants: InvariantConfig,
    pub baseline_healthy_calls: u32,
    pub cassette_out: Option<&'a Path>,
    pub report_out: Option<&'a Path>,
    pub enforce_invariants: bool,
    pub upstream_timeout: Duration,
}

/// Variant of [`run_stdio_proxy`] accepting a custom per-request upstream response timeout.
pub fn run_stdio_proxy_with_timeout<R: BufRead + Send + 'static, W: Write>(
    client_in: R,
    client_out: &mut W,
    opts: StdioProxyOptions<'_>,
    upstream_timeout: Duration,
) -> Result<SessionReport, ProxyError> {
    let mut guard = ChildGuard::spawn(opts.upstream_cmd)?;
    let up_in = guard
        .child
        .stdin
        .take()
        .ok_or_else(|| ProxyError::Upstream("upstream stdin unavailable".to_string()))?;
    let up_out = guard
        .child
        .stdout
        .take()
        .ok_or_else(|| ProxyError::Upstream("upstream stdout unavailable".to_string()))?;

    let report = run_stdio_proxy_over_streams(
        client_in,
        client_out,
        up_out,
        up_in,
        StdioStreamConfig {
            schedule: opts.schedule,
            seed: opts.seed,
            invariants: opts.invariants,
            baseline_healthy_calls: opts.baseline_healthy_calls,
            cassette_out: opts.cassette_out,
            report_out: opts.report_out,
            enforce_invariants: opts.enforce_invariants,
            upstream_timeout,
        },
    )?;
    guard.shutdown_graceful();
    Ok(report)
}

/// Core interposing `stdio` proxy engine operating over arbitrary bidirectional byte streams
/// (`client_in`/`client_out` and `up_out`/`up_in`).
pub(crate) fn run_stdio_proxy_over_streams<
    RClient: BufRead + Send + 'static,
    WClient: Write,
    RUp: Read + Send + 'static,
    WUp: Write,
>(
    client_in: RClient,
    client_out: &mut WClient,
    up_out: RUp,
    mut up_in: WUp,
    cfg: StdioStreamConfig<'_>,
) -> Result<SessionReport, ProxyError> {
    let upstream_timeout = cfg.upstream_timeout;
    let client_rx = spawn_client_reader(client_in);
    let up_rx = spawn_upstream_reader(up_out);

    let mut recorder = CassetteRecorder::new("stdio");
    let mut session = ChaosSession::new(
        Cassette::new("stdio", vec![], json!({})),
        cfg.schedule,
        cfg.seed,
        cfg.invariants,
        cfg.baseline_healthy_calls.max(1),
    );
    let started = Instant::now();

    {
        let mut relay = BidirectionalRelay {
            client_rx: &client_rx,
            up_rx: &up_rx,
            up_in: &mut up_in,
            client_out,
            queued_client_lines: VecDeque::new(),
            queued_registered_ids: HashSet::new(),
            timed_out_ids: HashSet::new(),
            timed_out_order: VecDeque::new(),
            cancel_tracker: InFlightCancelTracker::new(),
            client_eof: false,
            upstream_eof: false,
        };

        while let Some(line) = relay.next_client_line()? {
            if line.trim().is_empty() {
                continue;
            }
            let msg = match JsonRpcMessage::parse_line(&line) {
                Ok(m) => m,
                Err(err) => {
                    write_parse_error(relay.client_out, &err.to_string())?;
                    continue;
                }
            };

            match msg {
                JsonRpcMessage::Notification(notif) => {
                    if let Some(req_id) = extract_cancelled_request_id(&notif) {
                        let _ = relay
                            .cancel_tracker
                            .handle_client_cancel(&ClientScope::SingleClient, &req_id);
                    }
                    if writeln!(relay.up_in, "{line}").is_err() || relay.up_in.flush().is_err() {
                        break;
                    }
                    relay.drain_ready_upstream()?;
                }
                JsonRpcMessage::Response(_) => {
                    if writeln!(relay.up_in, "{line}").is_err() || relay.up_in.flush().is_err() {
                        break;
                    }
                    relay.drain_ready_upstream()?;
                }
                JsonRpcMessage::Request(req) => {
                    let now_ms = extract_virtual_time_ms(&req).unwrap_or_else(|| {
                        u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
                    });
                    let clean_req = strip_internal_chaos_params(&req);

                    let was_pre_registered = relay.queued_registered_ids.remove(&clean_req.id);
                    if !was_pre_registered
                        && relay
                            .cancel_tracker
                            .register_in_flight(
                                ClientScope::SingleClient,
                                clean_req.id.clone(),
                                clean_req.method.clone(),
                            )
                            .is_err()
                    {
                        let err_resp = JsonRpcResponse::error(
                            clean_req.id,
                            JsonRpcError::new(
                                McpErrorCode::INTERNAL_ERROR,
                                "maximum concurrent in-flight requests (1024) reached",
                                Some(json!({"status": 503})),
                            ),
                        );
                        writeln!(
                            relay.client_out,
                            "{}",
                            serde_json::to_string(&err_resp)
                                .map_err(|e| ProxyError::Protocol(e.to_string()))?
                        )?;
                        relay.client_out.flush()?;
                        continue;
                    }

                    if clean_req.method != "tools/call" {
                        let clean_line = serde_json::to_string(&clean_req)
                            .map_err(|e| ProxyError::Protocol(e.to_string()))?;
                        if writeln!(relay.up_in, "{clean_line}").is_err()
                            || relay.up_in.flush().is_err()
                        {
                            let _ = relay
                                .cancel_tracker
                                .complete_request(&ClientScope::SingleClient, &clean_req.id);
                            break;
                        }
                        let _ = relay.flush_queued_cancels_for(&clean_req.id);
                        match relay.wait_for_response(&clean_req.id, upstream_timeout)? {
                            UpstreamWait::Matched(resp_line, resp) => {
                                let was_cancelled = relay
                                    .cancel_tracker
                                    .complete_request(&ClientScope::SingleClient, &clean_req.id);
                                if was_cancelled {
                                    session.record_suppressed_ghost_response();
                                } else {
                                    record_pair(&mut recorder, &clean_req, &resp);
                                    if clean_req.method == "initialize" {
                                        if let Some(ref res) = resp.result {
                                            session.update_initialize_result(res.clone());
                                        }
                                    } else if clean_req.method == "tools/list" {
                                        let discovered = recorder.clone().finish().tools;
                                        session.update_tools(discovered);
                                    }
                                    writeln!(relay.client_out, "{resp_line}")?;
                                    relay.client_out.flush()?;
                                }
                            }
                            UpstreamWait::TimedOut => {
                                let _ = relay
                                    .cancel_tracker
                                    .complete_request(&ClientScope::SingleClient, &clean_req.id);
                                let err_resp = JsonRpcResponse::error(
                                    clean_req.id,
                                    JsonRpcError::new(
                                        McpErrorCode::GATEWAY_TIMEOUT,
                                        "upstream timed out waiting for JSON-RPC response",
                                        Some(json!({"status": 504})),
                                    ),
                                );
                                writeln!(
                                    relay.client_out,
                                    "{}",
                                    serde_json::to_string(&err_resp)
                                        .map_err(|e| ProxyError::Protocol(e.to_string()))?
                                )?;
                                relay.client_out.flush()?;
                            }
                            UpstreamWait::Eof => {
                                let _ = relay
                                    .cancel_tracker
                                    .complete_request(&ClientScope::SingleClient, &clean_req.id);
                                break;
                            }
                        }
                        continue;
                    }

                    let tool_name = clean_req
                        .params
                        .as_ref()
                        .and_then(|p| p.get("name"))
                        .and_then(Value::as_str)
                        .unwrap_or("");
                    let args = clean_req
                        .params
                        .as_ref()
                        .and_then(|p| p.get("arguments"))
                        .cloned()
                        .unwrap_or_else(|| json!({}));

                    let was_cancelled;
                    let dispatch = match session.begin_live_tool_call(
                        clean_req.id.clone(),
                        tool_name,
                        &args,
                        now_ms,
                    ) {
                        LiveCallPlan::ShortCircuit(d) => {
                            was_cancelled = relay
                                .cancel_tracker
                                .complete_request(&ClientScope::SingleClient, &clean_req.id);
                            d
                        }
                        LiveCallPlan::ForwardToUpstream(pending) => {
                            let clean_line = serde_json::to_string(&clean_req)
                                .map_err(|e| ProxyError::Protocol(e.to_string()))?;
                            let upstream_outcome = if writeln!(relay.up_in, "{clean_line}").is_err()
                                || relay.up_in.flush().is_err()
                            {
                                was_cancelled = relay
                                    .cancel_tracker
                                    .complete_request(&ClientScope::SingleClient, &clean_req.id);
                                Err(JsonRpcError::new(
                                    McpErrorCode::GATEWAY_ERROR,
                                    "upstream stdin closed before accepting request",
                                    Some(json!({"status": 502})),
                                ))
                            } else {
                                let _ = relay.flush_queued_cancels_for(&clean_req.id);
                                match relay.wait_for_response(&clean_req.id, upstream_timeout)? {
                                    UpstreamWait::Matched(_, resp) => {
                                        was_cancelled = relay.cancel_tracker.complete_request(
                                            &ClientScope::SingleClient,
                                            &clean_req.id,
                                        );
                                        record_pair(&mut recorder, &clean_req, &resp);
                                        if let Some(res) = resp.result {
                                            Ok(res)
                                        } else if let Some(err) = resp.error {
                                            Err(err)
                                        } else {
                                            Err(JsonRpcError::new(
                                                McpErrorCode::INTERNAL_ERROR,
                                                "upstream response omitted both result and error",
                                                None,
                                            ))
                                        }
                                    }
                                    UpstreamWait::TimedOut => {
                                        was_cancelled = relay.cancel_tracker.complete_request(
                                            &ClientScope::SingleClient,
                                            &clean_req.id,
                                        );
                                        Err(JsonRpcError::new(
                                            McpErrorCode::GATEWAY_TIMEOUT,
                                            "upstream timed out waiting for tools/call response",
                                            Some(json!({"status": 504})),
                                        ))
                                    }
                                    UpstreamWait::Eof => {
                                        was_cancelled = relay.cancel_tracker.complete_request(
                                            &ClientScope::SingleClient,
                                            &clean_req.id,
                                        );
                                        Err(JsonRpcError::new(
                                            McpErrorCode::GATEWAY_ERROR,
                                            "upstream closed stdout before replying",
                                            Some(json!({"status": 502})),
                                        ))
                                    }
                                }
                            };

                            session.complete_live_tool_call(pending, upstream_outcome)
                        }
                    };

                    if was_cancelled {
                        session.record_suppressed_ghost_response();
                        continue;
                    }

                    match dispatch {
                        SessionDispatch::JsonRpc { response, .. } => {
                            writeln!(
                                relay.client_out,
                                "{}",
                                serde_json::to_string(&response)
                                    .map_err(|e| ProxyError::Protocol(e.to_string()))?
                            )?;
                            relay.client_out.flush()?;
                        }
                        SessionDispatch::TruncatedRaw {
                            raw_payload,
                            eof_drop,
                            ..
                        } => {
                            if eof_drop {
                                relay.client_out.write_all(raw_payload.as_bytes())?;
                                relay.client_out.flush()?;
                                break;
                            }
                            writeln!(relay.client_out, "{raw_payload}")?;
                            relay.client_out.flush()?;
                        }
                    }
                }
            }
        }

        let _ = relay.drain_ready_upstream();
    }

    drop(up_in);

    if let Some(cassette_path) = cfg.cassette_out {
        let cassette = recorder.finish();
        cassette.save_to_path(cassette_path)?;
    }

    let report = session.build_session_report();
    if let Some(report_path) = cfg.report_out {
        write_report_file(report_path, &report)?;
    }
    if cfg.enforce_invariants && !report.passed {
        return Err(ProxyError::InvariantViolation(report.violations.len()));
    }
    Ok(report)
}

fn write_parse_error<W: Write>(writer: &mut W, msg: &str) -> Result<(), ProxyError> {
    let err_resp = JsonRpcResponse::error(
        JsonRpcId::Null,
        JsonRpcError::new(McpErrorCode::PARSE_ERROR, msg, None),
    );
    writeln!(
        writer,
        "{}",
        serde_json::to_string(&err_resp).map_err(|e| ProxyError::Protocol(e.to_string()))?
    )?;
    writer.flush()?;
    Ok(())
}

pub(crate) fn strip_internal_chaos_params(req: &JsonRpcRequest) -> JsonRpcRequest {
    let mut clean = req.clone();
    if let Some(Value::Object(ref mut map)) = clean.params {
        map.remove("_chaos_virtual_time_ms");
    }
    clean
}

pub(crate) fn record_pair(
    recorder: &mut CassetteRecorder,
    req: &JsonRpcRequest,
    resp: &JsonRpcResponse,
) {
    match req.method.as_str() {
        "initialize" => {
            if let Some(ref res) = resp.result {
                recorder.record_initialize(res.clone());
            }
        }
        "tools/list" => {
            if let Some(ref res) = resp.result {
                recorder.record_tools_list_value(res);
            }
        }
        "tools/call" => {
            let tool_name = req
                .params
                .as_ref()
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str);
            let args = req
                .params
                .as_ref()
                .and_then(|p| p.get("arguments"))
                .cloned()
                .unwrap_or_else(|| json!({}));
            let outcome = if let Some(ref res) = resp.result {
                Ok(res.clone())
            } else if let Some(ref err) = resp.error {
                Err(err.clone())
            } else {
                Ok(json!({}))
            };
            recorder.record_interaction("tools/call", tool_name, args, outcome);
        }
        other => {
            let params = req.params.clone().unwrap_or_else(|| json!({}));
            let outcome = if let Some(ref res) = resp.result {
                Ok(res.clone())
            } else if let Some(ref err) = resp.error {
                Err(err.clone())
            } else {
                Ok(json!({}))
            };
            recorder.record_interaction(other, None, params, outcome);
        }
    }
}

pub(crate) fn extract_virtual_time_ms(req: &JsonRpcRequest) -> Option<u64> {
    req.params
        .as_ref()
        .and_then(|p| p.get("_chaos_virtual_time_ms"))
        .and_then(Value::as_u64)
}

pub(crate) fn write_report_file(path: &Path, report: &SessionReport) -> Result<(), ProxyError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            std::fs::create_dir_all(parent)?;
        }
    }
    let json =
        serde_json::to_string_pretty(report).map_err(|e| ProxyError::Protocol(e.to_string()))?;
    std::fs::write(path, json)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::fault::ExpectedResolution;
    use std::net::{TcpListener, TcpStream};

    fn loopback_pipe() -> (TcpStream, TcpStream) {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let w = TcpStream::connect(addr).expect("connect");
        let (r, _) = listener.accept().expect("accept");
        let _ = w.set_nodelay(true);
        let _ = r.set_nodelay(true);
        (w, r)
    }

    #[test]
    fn pipelined_client_queue_is_bounded_at_max_queued_client_lines() {
        let (mut client_tx, proxy_in) = loopback_pipe();
        let (up_in, srv_in) = loopback_pipe();
        let (mut srv_out, up_out) = loopback_pipe();
        let (ready_tx, ready_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel::<()>();

        let up_thread = thread::spawn(move || {
            let mut br = BufReader::new(srv_in);
            let mut line = String::new();
            if br.read_line(&mut line).unwrap_or(0) > 0 {
                let _ = writeln!(
                    srv_out,
                    r#"{{"jsonrpc":"2.0","method":"notifications/progress","params":{{"progressToken":"q","progress":1}}}}"#
                );
                let _ = srv_out.flush();
                let _ = ready_tx.send(());
                let _ = release_rx.recv_timeout(Duration::from_secs(2));
            }
        });

        let proxy_thread = thread::spawn(move || {
            let mut out = Vec::new();
            run_stdio_proxy_over_streams(
                BufReader::new(proxy_in),
                &mut out,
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
        });

        writeln!(client_tx, r#"{{"jsonrpc":"2.0","id":1,"method":"ping"}}"#).unwrap();
        client_tx.flush().unwrap();
        ready_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("ready");

        // Queue one pipelined request, then flood notifications past MAX_QUEUED_CLIENT_LINES.
        let mut flood = String::from("{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"ping\"}\n");
        for _ in 0..=MAX_QUEUED_CLIENT_LINES {
            flood.push_str("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/ping\"}\n");
        }
        let _ = client_tx.write_all(flood.as_bytes());
        let _ = client_tx.flush();
        drop(client_tx);

        let res = proxy_thread.join().expect("join proxy");
        drop(release_tx);
        up_thread.join().expect("join upstream");

        match res {
            Err(ProxyError::Protocol(msg)) => {
                assert!(
                    msg.contains("maximum queued pipelined client messages"),
                    "unexpected protocol error: {msg}"
                );
            }
            other => panic!("expected queued pipelined cap Protocol error, got {other:?}"),
        }
    }
}

//! Loopback-only MCP HTTP+SSE proxy (`record`, `proxy`, `replay`) built on `std::net`
//! with zero external HTTP or async runtime crates.
//!
//! Security & concurrency controls:
//! - Loopback-only `--listen` + strict `Host` (DNS rebinding) & `Origin` (browser CSRF) checks
//! - Strict `Content-Type: application/json` enforcement on `POST /mcp` and `POST /message`
//! - 128-bit CSPRNG (`/dev/urandom`) SSE session IDs
//! - Bounded concurrent HTTP worker limit (`MAX_CONCURRENT_HTTP_WORKERS = 64`), total per-request
//!   deadline (`5 s`, defeating slowloris), resilient non-panicking accept loop
//! - Isolated 64-slot SSE session hub with keepalive heartbeats (`15 s`) and idle eviction (`300 s`)
//! - Atomic two-phase `ChaosSession` live interposition with serialized live-call gate, faithful
//!   upstream error propagation, hop-by-hop header stripping, `Mcp-Session-Id`/`MCP-Protocol-Version`
//!   forwarding, client notification forwarding, and Streamable HTTP SSE upstream parsing

use crate::cassette::{Cassette, CassetteRecorder};
use crate::fault::{ExpectedResolution, FaultSchedule};
use crate::invariants::InvariantConfig;
use crate::metrics::SessionReport;
use crate::protocol::{
    extract_cancelled_request_id, extract_progress_token, JsonRpcError, JsonRpcMessage,
    JsonRpcRequest, JsonRpcResponse, McpErrorCode, METHOD_PROGRESS,
};
use crate::proxy::http::{
    extract_jsonrpc_from_http_response, http_client_post_json, read_http_request_with_deadline,
    write_http_response, write_http_response_streamed, HttpParseError, HttpRequest, HttpResponse,
};
use crate::proxy::stdio::{
    extract_virtual_time_ms, record_pair, strip_internal_chaos_params, write_report_file,
};
use crate::proxy::{
    generate_random_session_id, is_json_content_type, sanitize_header_value, sanitize_sse_field,
    validate_loopback_bind, validate_loopback_host_header, validate_loopback_origin_header,
    validate_upstream_url, ClientScope, InFlightCancelTracker, ParsedHttpUrl, ProxyError,
    MAX_CONCURRENT_HTTP_WORKERS, MAX_SSE_SESSIONS, SSE_CHANNEL_CAPACITY, SSE_HEARTBEAT_SECS,
    SSE_IDLE_TIMEOUT_SECS, TOTAL_HTTP_REQUEST_DEADLINE_SECS,
};
use crate::session::{ChaosSession, LiveCallPlan, SessionDispatch};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::io::Write;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{self, SyncSender};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

/// Streaming, fragmentation, progress, and cancellation chaos profile attached to an SSE replay proxy.
///
/// Passed to [`SseProxyHandle::start_replay_with_profile`] so [`SseProxyConfig`] remains
/// completely source-compatible with existing struct-literal callers.
#[derive(Debug, Default, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(default)]
pub struct StreamChaosProfile {
    /// Deterministic write fragment size in bytes (`>= 1` when `Some`); splits multibyte UTF-8
    /// payloads across TCP / chunk boundaries.
    pub fragment_chunk_bytes: Option<usize>,
    /// Emit RFC 9112 `Transfer-Encoding: chunked` framing on `POST /mcp` responses.
    pub use_chunked_encoding: bool,
    /// When `true`, emit `text/event-stream` whenever `Accept` contains `text/event-stream`
    /// (even alongside `application/json`). When `false`, preserves default JSON-first selection.
    pub force_sse_response: bool,
    /// Number of `notifications/progress` frames (`0..=64`) emitted before the final result,
    /// strictly gated on the request carrying `params._meta.progressToken`.
    pub progress_events_per_call: u32,
    /// When `Some(pct)` (`1..=99`), writes only `pct%` of the body bytes and abruptly closes the
    /// TCP stream without `0\r\n\r\n` or remaining bytes.
    pub mid_stream_eof_percent: Option<u8>,
    /// Chaos probe option simulating a buggy upstream that still emits a late ghost response
    /// after client-originated `notifications/cancelled`.
    pub emit_ghost_after_cancel: bool,
    /// Opt-in LSP-style `-32800` cancellation error mode (`false` by default; MCP suppresses
    /// responses to cancelled requests by default).
    pub emit_lsp_cancelled_error: bool,
    /// Optional bounded replay delay in milliseconds (`<= 2000`) to hold non-`initialize`
    /// replay requests in flight for concurrent cancellation testing.
    pub replay_delay_ms: u64,
}

impl StreamChaosProfile {
    fn uses_streamed_writer(&self) -> bool {
        self.use_chunked_encoding
            || self.fragment_chunk_bytes.is_some()
            || self.mid_stream_eof_percent.is_some()
    }
}

/// Configuration for starting an offline loopback HTTP+SSE replay server.
#[derive(Debug, Clone)]
pub struct SseProxyConfig {
    /// Loopback bind address (`127.0.0.1:<port>` or `[::1]:<port>`).
    pub listen_addr: String,
    /// Loaded Cassette v1 for offline replay.
    pub cassette: Cassette,
    /// Fault schedule to inject.
    pub schedule: FaultSchedule,
    /// Deterministic PRNG seed.
    pub seed: u64,
    /// Invariant thresholds enforced by the shared `ChaosSession`.
    pub invariants: InvariantConfig,
    /// Baseline healthy tool-call count for retry-amplification reporting.
    pub baseline_healthy_calls: u32,
}

/// Configuration for starting a live interposing loopback HTTP+SSE fault proxy.
#[derive(Debug, Clone)]
pub struct SseLiveProxyConfig {
    /// Loopback bind address (`127.0.0.1:<port>` or `[::1]:<port>`).
    pub listen_addr: String,
    /// Upstream HTTP MCP endpoint URL (`http://127.0.0.1:...`).
    pub upstream_url: String,
    /// Explicitly allow non-loopback upstream HTTP targets.
    pub allow_remote_upstream: bool,
    /// Fault schedule to interpose.
    pub schedule: FaultSchedule,
    /// Deterministic PRNG seed.
    pub seed: u64,
    /// Invariant thresholds.
    pub invariants: InvariantConfig,
    /// Baseline healthy tool calls for retry-amplification checks.
    pub baseline_healthy_calls: u32,
    /// Optional output Cassette v1 path.
    pub cassette_out: Option<PathBuf>,
    /// Optional output SessionReport JSON path.
    pub report_out: Option<PathBuf>,
}

#[derive(Debug, Clone)]
enum ServerMode {
    Replay,
    Record {
        upstream: ParsedHttpUrl,
        cassette_out: PathBuf,
    },
    LiveProxy {
        upstream: ParsedHttpUrl,
        cassette_out: Option<PathBuf>,
    },
}

struct SseSessionHub {
    sessions: Mutex<BTreeMap<String, SyncSender<String>>>,
}

impl SseSessionHub {
    fn new() -> Self {
        Self {
            sessions: Mutex::new(BTreeMap::new()),
        }
    }

    fn open_session(&self) -> Result<Option<(String, mpsc::Receiver<String>)>, ProxyError> {
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if guard.len() >= MAX_SSE_SESSIONS {
            return Ok(None);
        }
        let sid = generate_random_session_id()?;
        let (tx, rx) = mpsc::sync_channel(SSE_CHANNEL_CAPACITY);
        guard.insert(sid.clone(), tx);
        Ok(Some((sid, rx)))
    }

    fn has_session(&self, session_id: &str) -> bool {
        if session_id.len() != 32 || !session_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return false;
        }
        let guard = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.contains_key(session_id)
    }

    fn send_event(&self, session_id: &str, event: &str, data: &str) -> Result<(), u16> {
        if session_id.len() != 32 || !session_id.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(404);
        }
        let guard = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let Some(tx) = guard.get(session_id) else {
            return Err(404);
        };
        let safe_ev = sanitize_sse_field(event);
        let safe_data = sanitize_sse_field(data);
        let frame = format!("event: {safe_ev}\ndata: {safe_data}\n\n");
        tx.try_send(frame).map_err(|_| 503u16)
    }

    fn close_session(&self, session_id: &str) {
        let mut guard = self
            .sessions
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        guard.remove(session_id);
    }
}

struct SharedState {
    mode: ServerMode,
    session: Mutex<ChaosSession>,
    /// Serializes live-proxy `begin_live_tool_call -> upstream -> complete_live_tool_call` so
    /// concurrent HTTP requests cannot race between FSM evaluation and commit.
    live_call_gate: Mutex<()>,
    recorder: Mutex<CassetteRecorder>,
    hub: SseSessionHub,
    stream_profile: StreamChaosProfile,
    cancel_tracker: Mutex<InFlightCancelTracker>,
    active_workers: AtomicUsize,
    started: Instant,
    stop: Arc<AtomicBool>,
}

struct WorkerPermit {
    state: Arc<SharedState>,
}

impl WorkerPermit {
    fn try_acquire(state: &Arc<SharedState>) -> Option<Self> {
        let mut cur = state.active_workers.load(Ordering::Relaxed);
        loop {
            if cur >= MAX_CONCURRENT_HTTP_WORKERS {
                return None;
            }
            match state.active_workers.compare_exchange_weak(
                cur,
                cur + 1,
                Ordering::AcqRel,
                Ordering::Relaxed,
            ) {
                Ok(_) => {
                    return Some(Self {
                        state: Arc::clone(state),
                    });
                }
                Err(next) => cur = next,
            }
        }
    }
}

impl Drop for WorkerPermit {
    fn drop(&mut self) {
        self.state.active_workers.fetch_sub(1, Ordering::AcqRel);
    }
}

/// Running loopback HTTP+SSE proxy handle with clean shutdown and report retrieval.
pub struct SseProxyHandle {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    shutdown_done: AtomicBool,
    state: Arc<SharedState>,
    accept_thread: Option<JoinHandle<()>>,
    report_out: Option<PathBuf>,
}

impl SseProxyHandle {
    /// Starts an offline `$0` loopback HTTP+SSE replay proxy with default streaming behavior.
    pub fn start_replay(cfg: SseProxyConfig) -> Result<Self, ProxyError> {
        Self::start_replay_with_profile(cfg, StreamChaosProfile::default())
    }

    /// Starts an offline `$0` loopback HTTP+SSE replay proxy configured with a [`StreamChaosProfile`].
    pub fn start_replay_with_profile(
        cfg: SseProxyConfig,
        profile: StreamChaosProfile,
    ) -> Result<Self, ProxyError> {
        let bind_addr = validate_loopback_bind(&cfg.listen_addr)?;
        let session = ChaosSession::new(
            cfg.cassette,
            cfg.schedule,
            cfg.seed,
            cfg.invariants,
            cfg.baseline_healthy_calls,
        );
        Self::start_inner(bind_addr, ServerMode::Replay, session, None, profile)
    }

    /// Starts a live loopback HTTP+SSE cassette recording proxy forwarding to `upstream_url`.
    pub fn start_record(
        listen_addr: &str,
        upstream_url: &str,
        allow_remote_upstream: bool,
        cassette_out: PathBuf,
    ) -> Result<Self, ProxyError> {
        let bind_addr = validate_loopback_bind(listen_addr)?;
        let upstream = validate_upstream_url(upstream_url, allow_remote_upstream)?;
        let session = ChaosSession::new(
            Cassette::new("sse", vec![], json!({})),
            FaultSchedule::named(
                "record_passthrough",
                vec![],
                ExpectedResolution::MustRecover,
            ),
            0,
            InvariantConfig::default(),
            1,
        );
        Self::start_inner(
            bind_addr,
            ServerMode::Record {
                upstream,
                cassette_out,
            },
            session,
            None,
            StreamChaosProfile::default(),
        )
    }

    /// Starts a live interposing loopback HTTP+SSE fault-injection proxy forwarding to `upstream_url`.
    pub fn start_live_proxy(cfg: SseLiveProxyConfig) -> Result<Self, ProxyError> {
        let bind_addr = validate_loopback_bind(&cfg.listen_addr)?;
        let upstream = validate_upstream_url(&cfg.upstream_url, cfg.allow_remote_upstream)?;
        let session = ChaosSession::new(
            Cassette::new("sse", vec![], json!({})),
            cfg.schedule,
            cfg.seed,
            cfg.invariants,
            cfg.baseline_healthy_calls.max(1),
        );
        Self::start_inner(
            bind_addr,
            ServerMode::LiveProxy {
                upstream,
                cassette_out: cfg.cassette_out,
            },
            session,
            cfg.report_out,
            StreamChaosProfile::default(),
        )
    }

    /// Attaches an output path to persist the session JSON report on shutdown.
    pub fn set_report_out(&mut self, path: Option<PathBuf>) {
        self.report_out = path;
    }

    fn start_inner(
        bind_addr: SocketAddr,
        mode: ServerMode,
        session: ChaosSession,
        report_out: Option<PathBuf>,
        stream_profile: StreamChaosProfile,
    ) -> Result<Self, ProxyError> {
        let listener = TcpListener::bind(bind_addr)?;
        let addr = listener.local_addr()?;
        let stop = Arc::new(AtomicBool::new(false));
        let state = Arc::new(SharedState {
            mode,
            session: Mutex::new(session),
            live_call_gate: Mutex::new(()),
            recorder: Mutex::new(CassetteRecorder::new("sse")),
            hub: SseSessionHub::new(),
            stream_profile,
            cancel_tracker: Mutex::new(InFlightCancelTracker::new()),
            active_workers: AtomicUsize::new(0),
            started: Instant::now(),
            stop: Arc::clone(&stop),
        });

        let thread_state = Arc::clone(&state);
        let thread_stop = Arc::clone(&stop);
        let accept_thread = thread::Builder::new()
            .name("tcs-sse-accept".to_string())
            .spawn(move || {
                for incoming in listener.incoming() {
                    if thread_stop.load(Ordering::Relaxed) {
                        break;
                    }
                    match incoming {
                        Ok(mut stream) => {
                            let Some(permit) = WorkerPermit::try_acquire(&thread_state) else {
                                let _ = stream.set_write_timeout(Some(Duration::from_millis(250)));
                                let _ = write_http_response(
                                    &mut stream,
                                    &HttpResponse::text(503, "server busy: worker limit reached"),
                                );
                                continue;
                            };
                            let st = Arc::clone(&thread_state);
                            if thread::Builder::new()
                                .name("tcs-http-worker".to_string())
                                .spawn(move || {
                                    handle_connection(stream, st, permit);
                                })
                                .is_err()
                            {
                                // Permit drops automatically; avoid panicking the accept thread.
                                thread::sleep(Duration::from_millis(20));
                            }
                        }
                        Err(_) => {
                            // Avoid spinning hot under EMFILE or transient accept errors.
                            thread::sleep(Duration::from_millis(20));
                        }
                    }
                }
            })?;

        Ok(Self {
            addr,
            stop,
            shutdown_done: AtomicBool::new(false),
            state,
            accept_thread: Some(accept_thread),
            report_out,
        })
    }

    /// Returns the actual bound loopback socket address (resolving port `0`).
    #[must_use]
    pub fn addr(&self) -> SocketAddr {
        self.addr
    }

    /// Returns a snapshot of the current session telemetry report without shutting down.
    #[must_use]
    pub fn snapshot_report(&self) -> SessionReport {
        self.state
            .session
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .build_session_report()
    }

    /// Polls until `(scope, id)` is registered as in flight on this proxy or `timeout` elapses.
    #[must_use]
    pub(crate) fn wait_until_in_flight(
        &self,
        scope: &ClientScope,
        id: &crate::protocol::JsonRpcId,
        timeout: Duration,
    ) -> bool {
        let deadline = Instant::now() + timeout;
        while Instant::now() < deadline {
            let active = {
                let tracker = self
                    .state
                    .cancel_tracker
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                tracker.is_in_flight(scope, id)
            };
            if active {
                return true;
            }
            thread::sleep(Duration::from_millis(1));
        }
        false
    }

    /// Gracefully stops the listener, waits briefly for in-flight requests to drain,
    /// flushes recorded cassettes/reports (propagating I/O errors), and returns [`SessionReport`].
    pub fn shutdown_checked(mut self) -> Result<SessionReport, ProxyError> {
        self.stop_accept_and_drain();
        match &self.state.mode {
            ServerMode::Record { cassette_out, .. } => {
                let rec = self
                    .state
                    .recorder
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                rec.clone().finish().save_to_path(cassette_out)?;
            }
            ServerMode::LiveProxy {
                cassette_out: Some(path),
                ..
            } => {
                let rec = self
                    .state
                    .recorder
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                rec.clone().finish().save_to_path(path)?;
            }
            _ => {}
        }
        let report = self.snapshot_report();
        if let Some(ref p) = self.report_out {
            write_report_file(p, &report)?;
        }
        Ok(report)
    }

    /// Gracefully stops the listener, flushes cassettes/reports, and returns the final [`SessionReport`].
    pub fn shutdown(self) -> SessionReport {
        match self.shutdown_checked() {
            Ok(rep) => rep,
            Err(err) => {
                eprintln!("warning: proxy shutdown persistence failed: {err}");
                SessionReport {
                    schedule_name: String::new(),
                    seed: 0,
                    tools_schema_sha256: String::new(),
                    total_attempts: 0,
                    baseline_healthy_calls: 1,
                    retry_amplification: 0.0,
                    tokens_used: 0,
                    wasted_tokens: 0,
                    duplicate_side_effects: 0,
                    retry_after_violations: 0,
                    suppressed_ghost_responses: 0,
                    violations: vec![],
                    passed: false,
                    coverage: crate::metrics::TransitionCoverage::from_counts(BTreeMap::new()),
                }
            }
        }
    }

    fn stop_accept_and_drain(&mut self) {
        if self.shutdown_done.swap(true, Ordering::AcqRel) {
            return;
        }
        self.stop.store(true, Ordering::Relaxed);
        let _ = TcpStream::connect(self.addr);
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        // Wait up to 500 ms for in-flight HTTP request workers to finish before flushing cassettes.
        let drain_deadline = Instant::now() + Duration::from_millis(500);
        while self.state.active_workers.load(Ordering::Acquire) > 0
            && Instant::now() < drain_deadline
        {
            thread::sleep(Duration::from_millis(5));
        }
    }
}

impl Drop for SseProxyHandle {
    fn drop(&mut self) {
        self.stop_accept_and_drain();
    }
}

fn handle_connection(mut stream: TcpStream, state: Arc<SharedState>, permit: WorkerPermit) {
    let deadline = Instant::now() + Duration::from_secs(TOTAL_HTTP_REQUEST_DEADLINE_SECS);
    let _ = stream.set_write_timeout(Some(Duration::from_secs(5)));

    let req = match read_http_request_with_deadline(&mut stream, deadline) {
        Ok(Some(r)) => r,
        Ok(None) => return,
        Err(HttpParseError::BadRequest(msg)) => {
            let _ = write_http_response(&mut stream, &HttpResponse::text(400, msg));
            return;
        }
        Err(HttpParseError::HeadersTooLarge) => {
            let _ = write_http_response(&mut stream, &HttpResponse::text(431, "headers too large"));
            return;
        }
        Err(HttpParseError::PayloadTooLarge) => {
            let _ = write_http_response(&mut stream, &HttpResponse::text(413, "payload too large"));
            return;
        }
        Err(HttpParseError::Timeout) => {
            let _ = write_http_response(&mut stream, &HttpResponse::text(408, "request timeout"));
            return;
        }
        Err(HttpParseError::Io(_)) => return,
    };

    // High 4 defense: validate loopback Host header (DNS-rebinding protection).
    match req.headers.get("host") {
        Some(h) if validate_loopback_host_header(h) => {}
        _ => {
            let _ = write_http_response(
                &mut stream,
                &HttpResponse::text(403, "forbidden: non-loopback or missing Host header"),
            );
            return;
        }
    }

    // High 4 defense: validate loopback Origin header when present (browser CSRF protection).
    if let Some(origin) = req.headers.get("origin") {
        if !validate_loopback_origin_header(origin) {
            let _ = write_http_response(
                &mut stream,
                &HttpResponse::text(403, "forbidden: non-loopback Origin header rejected"),
            );
            return;
        }
    }

    match (req.method.as_str(), req.path.as_str()) {
        ("GET", "/health") => {
            let _ = write_http_response(
                &mut stream,
                &HttpResponse::json(200, br#"{"status":"ok"}"#.to_vec(), vec![]),
            );
        }
        ("GET", "/sse") => {
            // Release HTTP worker permit immediately so up to 64 long-lived SSE streams
            // (bounded independently by MAX_SSE_SESSIONS) can NEVER starve POST workers!
            drop(permit);
            serve_classic_sse_stream(stream, state);
        }
        ("POST", "/message") => {
            if !has_json_content_type(&req) {
                let _ = write_http_response(
                    &mut stream,
                    &HttpResponse::text(415, "Content-Type must be application/json"),
                );
                return;
            }
            let resp = handle_classic_post_message(&req, &state);
            let _ = write_http_response(&mut stream, &resp);
        }
        ("POST", "/mcp") => {
            if !has_json_content_type(&req) {
                let _ = write_http_response(
                    &mut stream,
                    &HttpResponse::text(415, "Content-Type must be application/json"),
                );
                return;
            }
            let resp = handle_streamable_post_mcp(&req, &state);
            if state.stream_profile.uses_streamed_writer() && resp.status == 200 {
                let _ = write_http_response_streamed(
                    &mut stream,
                    &resp,
                    state.stream_profile.use_chunked_encoding,
                    state.stream_profile.fragment_chunk_bytes,
                    state.stream_profile.mid_stream_eof_percent,
                );
            } else {
                let _ = write_http_response(&mut stream, &resp);
            }
        }
        _ => {
            let _ = write_http_response(&mut stream, &HttpResponse::text(404, "not found"));
        }
    }
}

fn has_json_content_type(req: &HttpRequest) -> bool {
    req.headers
        .get("content-type")
        .is_some_and(|ct| is_json_content_type(ct))
}

fn serve_classic_sse_stream(mut stream: TcpStream, state: Arc<SharedState>) {
    let session_open = match state.hub.open_session() {
        Ok(Some(pair)) => pair,
        Ok(None) => {
            let _ = write_http_response(
                &mut stream,
                &HttpResponse::text(503, "maximum concurrent SSE sessions reached"),
            );
            return;
        }
        Err(_) => {
            let _ = write_http_response(
                &mut stream,
                &HttpResponse::text(500, "failed to allocate SSE session id"),
            );
            return;
        }
    };
    let (session_id, rx) = session_open;

    let head = concat!(
        "HTTP/1.1 200 OK\r\n",
        "Content-Type: text/event-stream\r\n",
        "Cache-Control: no-cache\r\n",
        "Connection: keep-alive\r\n\r\n"
    );
    if stream.write_all(head.as_bytes()).is_err() {
        state.hub.close_session(&session_id);
        return;
    }
    let endpoint_frame = format!("event: endpoint\ndata: /message?sessionId={session_id}\n\n");
    if stream.write_all(endpoint_frame.as_bytes()).is_err() || stream.flush().is_err() {
        state.hub.close_session(&session_id);
        return;
    }

    let mut last_activity = Instant::now();
    let mut last_heartbeat = Instant::now();
    let heartbeat_interval = Duration::from_secs(SSE_HEARTBEAT_SECS);
    let idle_timeout = Duration::from_secs(SSE_IDLE_TIMEOUT_SECS);

    while !state.stop.load(Ordering::Relaxed) {
        if last_activity.elapsed() >= idle_timeout {
            break;
        }
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(frame) => {
                if stream.write_all(frame.as_bytes()).is_err() || stream.flush().is_err() {
                    break;
                }
                last_activity = Instant::now();
                last_heartbeat = Instant::now();
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if last_heartbeat.elapsed() >= heartbeat_interval {
                    if stream.write_all(b": keepalive\n\n").is_err() || stream.flush().is_err() {
                        break;
                    }
                    last_heartbeat = Instant::now();
                }
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }

    state.hub.close_session(&session_id);
}

fn handle_classic_post_message(req: &HttpRequest, state: &SharedState) -> HttpResponse {
    let Some(session_id) = extract_query_param(&req.query, "sessionId") else {
        return HttpResponse::text(400, "missing sessionId query parameter");
    };
    // Verify session exists BEFORE executing any upstream side effect or mutating FSM/ledger.
    if !state.hub.has_session(&session_id) {
        return HttpResponse::text(404, "unknown or expired SSE sessionId");
    }

    let body_str = match std::str::from_utf8(&req.body) {
        Ok(s) => s,
        Err(_) => return HttpResponse::text(400, "request body must be valid UTF-8"),
    };
    let msg = match JsonRpcMessage::parse_line(body_str) {
        Ok(m) => m,
        Err(err) => return HttpResponse::text(400, err.to_string()),
    };

    let scope = ClientScope::SseSession(session_id.clone());
    match msg {
        JsonRpcMessage::Notification(notif) => {
            if let Some(req_id) = extract_cancelled_request_id(&notif) {
                let mut tracker = state
                    .cancel_tracker
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let _ = tracker.handle_client_cancel(&scope, &req_id);
            }
            forward_notification_if_live(req, &req.body, state);
            HttpResponse::text(202, "accepted")
        }
        JsonRpcMessage::Response(_) => {
            forward_notification_if_live(req, &req.body, state);
            HttpResponse::text(202, "accepted")
        }
        JsonRpcMessage::Request(rpc_req) => {
            let now_ms = extract_http_time_ms(req, &rpc_req, state.started);
            let clean_req = strip_internal_chaos_params(&rpc_req);
            let mcp_headers = collect_forward_mcp_headers(req);
            let progress_token = extract_progress_token(&clean_req);

            {
                let mut tracker = state
                    .cancel_tracker
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if tracker
                    .register_in_flight(
                        scope.clone(),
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
                    return HttpResponse::json(
                        503,
                        serde_json::to_vec(&err_resp).unwrap_or_default(),
                        vec![],
                    );
                }
            }

            if matches!(state.mode, ServerMode::Replay)
                && state.stream_profile.replay_delay_ms > 0
                && clean_req.method != "initialize"
            {
                thread::sleep(Duration::from_millis(
                    state.stream_profile.replay_delay_ms.min(2_000),
                ));
            }

            let eval_result = evaluate_rpc_request(&clean_req, now_ms, &mcp_headers, state);
            let was_cancelled = {
                let mut tracker = state
                    .cancel_tracker
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                tracker.complete_request(&scope, &clean_req.id)
            };

            if was_cancelled {
                if state.stream_profile.emit_lsp_cancelled_error {
                    {
                        let mut sess = state
                            .session
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        sess.record_suppressed_ghost_response();
                    }
                    let cancel_resp = JsonRpcResponse::error(
                        clean_req.id,
                        JsonRpcError::new(
                            McpErrorCode::LSP_REQUEST_CANCELLED,
                            "request cancelled",
                            None,
                        ),
                    );
                    let payload = serde_json::to_string(&cancel_resp).unwrap_or_default();
                    let _ = state.hub.send_event(&session_id, "message", &payload);
                    return HttpResponse::text(202, "accepted");
                }
                if !state.stream_profile.emit_ghost_after_cancel {
                    {
                        let mut sess = state
                            .session
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        sess.record_suppressed_ghost_response();
                    }
                    return HttpResponse::text(202, "accepted");
                }
            }

            match eval_result {
                Ok((
                    SessionDispatch::JsonRpc {
                        http_status,
                        retry_after_ms,
                        etag,
                        response,
                        ..
                    },
                    up_mcp_headers,
                )) => {
                    if http_status == 200 {
                        if let Some(ref token) = progress_token {
                            let count = state.stream_profile.progress_events_per_call.min(64);
                            for step in 1..=count {
                                let notif = json!({
                                    "jsonrpc": "2.0",
                                    "method": METHOD_PROGRESS,
                                    "params": {
                                        "progressToken": token,
                                        "progress": step,
                                        "total": count
                                    }
                                });
                                let line = serde_json::to_string(&notif).unwrap_or_default();
                                let _ = state.hub.send_event(&session_id, "message", &line);
                            }
                        }
                    }
                    let payload = serde_json::to_string(&response).unwrap_or_default();
                    if let Err(code) = state.hub.send_event(&session_id, "message", &payload) {
                        return HttpResponse::text(code, "SSE session unavailable");
                    }
                    if http_status == 200 {
                        let mut resp = HttpResponse::text(202, "accepted");
                        resp.headers.extend(up_mcp_headers);
                        resp
                    } else {
                        let mut hdrs = build_fault_headers(retry_after_ms, etag.as_deref());
                        hdrs.extend(up_mcp_headers);
                        HttpResponse::json(http_status, payload.into_bytes(), hdrs)
                    }
                }
                Ok((SessionDispatch::TruncatedRaw { raw_payload, .. }, _)) => {
                    let _ = state.hub.send_event(&session_id, "message", &raw_payload);
                    HttpResponse::text(202, "accepted")
                }
                Err(resp) => resp.without_hop_by_hop_headers(),
            }
        }
    }
}

fn handle_streamable_post_mcp(req: &HttpRequest, state: &SharedState) -> HttpResponse {
    let body_str = match std::str::from_utf8(&req.body) {
        Ok(s) => s,
        Err(_) => return HttpResponse::text(400, "request body must be valid UTF-8"),
    };
    let msg = match JsonRpcMessage::parse_line(body_str) {
        Ok(m) => m,
        Err(err) => {
            let rpc_err = crate::protocol::JsonRpcResponse::error(
                crate::protocol::JsonRpcId::Null,
                JsonRpcError::new(McpErrorCode::PARSE_ERROR, err.to_string(), None),
            );
            return HttpResponse::json(
                400,
                serde_json::to_vec(&rpc_err).unwrap_or_default(),
                vec![],
            );
        }
    };

    let scope = match req.headers.get("mcp-session-id") {
        Some(sid) if !sid.trim().is_empty() => ClientScope::McpSession(sid.trim().to_string()),
        _ => ClientScope::SingleClient,
    };

    match msg {
        JsonRpcMessage::Notification(notif) => {
            if let Some(req_id) = extract_cancelled_request_id(&notif) {
                let mut tracker = state
                    .cancel_tracker
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                let _ = tracker.handle_client_cancel(&scope, &req_id);
            }
            let extra = forward_notification_if_live(req, &req.body, state);
            let mut resp = HttpResponse::text(202, "accepted");
            resp.headers.extend(extra);
            resp
        }
        JsonRpcMessage::Response(_) => {
            let extra = forward_notification_if_live(req, &req.body, state);
            let mut resp = HttpResponse::text(202, "accepted");
            resp.headers.extend(extra);
            resp
        }
        JsonRpcMessage::Request(rpc_req) => {
            let now_ms = extract_http_time_ms(req, &rpc_req, state.started);
            let clean_req = strip_internal_chaos_params(&rpc_req);
            let mcp_headers = collect_forward_mcp_headers(req);
            let progress_token = extract_progress_token(&clean_req);
            let wants_sse = if state.stream_profile.force_sse_response {
                req.headers
                    .get("accept")
                    .is_some_and(|a| a.contains("text/event-stream"))
            } else {
                req.headers.get("accept").is_some_and(|a| {
                    a.contains("text/event-stream") && !a.contains("application/json")
                })
            };

            {
                let mut tracker = state
                    .cancel_tracker
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                if tracker
                    .register_in_flight(
                        scope.clone(),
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
                    return HttpResponse::json(
                        503,
                        serde_json::to_vec(&err_resp).unwrap_or_default(),
                        vec![],
                    );
                }
            }

            if matches!(state.mode, ServerMode::Replay)
                && state.stream_profile.replay_delay_ms > 0
                && clean_req.method != "initialize"
            {
                thread::sleep(Duration::from_millis(
                    state.stream_profile.replay_delay_ms.min(2_000),
                ));
            }

            let eval_result = evaluate_rpc_request(&clean_req, now_ms, &mcp_headers, state);
            let was_cancelled = {
                let mut tracker = state
                    .cancel_tracker
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                tracker.complete_request(&scope, &clean_req.id)
            };

            if was_cancelled {
                if state.stream_profile.emit_lsp_cancelled_error {
                    {
                        let mut sess = state
                            .session
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        sess.record_suppressed_ghost_response();
                    }
                    let cancel_resp = JsonRpcResponse::error(
                        clean_req.id,
                        JsonRpcError::new(
                            McpErrorCode::LSP_REQUEST_CANCELLED,
                            "request cancelled",
                            None,
                        ),
                    );
                    return HttpResponse::json(
                        200,
                        serde_json::to_vec(&cancel_resp).unwrap_or_default(),
                        vec![],
                    );
                }
                if !state.stream_profile.emit_ghost_after_cancel {
                    {
                        let mut sess = state
                            .session
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        sess.record_suppressed_ghost_response();
                    }
                    return HttpResponse::text(202, "accepted");
                }
            }

            match eval_result {
                Ok((
                    SessionDispatch::JsonRpc {
                        http_status,
                        retry_after_ms,
                        etag,
                        response,
                        ..
                    },
                    up_mcp_headers,
                )) => {
                    let mut extra = build_fault_headers(retry_after_ms, etag.as_deref());
                    extra.extend(up_mcp_headers);
                    let body = serde_json::to_vec(&response).unwrap_or_default();
                    if wants_sse && http_status == 200 {
                        let mut sse_text = String::new();
                        if let Some(ref token) = progress_token {
                            let count = state.stream_profile.progress_events_per_call.min(64);
                            for step in 1..=count {
                                let notif = json!({
                                    "jsonrpc": "2.0",
                                    "method": METHOD_PROGRESS,
                                    "params": {
                                        "progressToken": token,
                                        "progress": step,
                                        "total": count
                                    }
                                });
                                let line = serde_json::to_string(&notif).unwrap_or_default();
                                let safe_line = sanitize_sse_field(&line);
                                sse_text
                                    .push_str(&format!("event: message\ndata: {safe_line}\n\n"));
                            }
                        }
                        let safe = sanitize_sse_field(&String::from_utf8_lossy(&body));
                        sse_text.push_str(&format!("event: message\ndata: {safe}\n\n"));
                        let mut headers =
                            vec![("Content-Type".to_string(), "text/event-stream".to_string())];
                        headers.extend(extra);
                        HttpResponse {
                            status: 200,
                            reason: "OK".to_string(),
                            headers,
                            body: sse_text.into_bytes(),
                        }
                    } else {
                        HttpResponse::json(http_status, body, extra)
                    }
                }
                Ok((
                    SessionDispatch::TruncatedRaw {
                        http_status,
                        raw_payload,
                        ..
                    },
                    up_mcp_headers,
                )) => {
                    if wants_sse {
                        // Sanitize CR/LF even on truncated SSE payloads to prevent frame injection.
                        let safe = sanitize_sse_field(&raw_payload);
                        let sse_body = format!("event: message\ndata: {safe}").into_bytes();
                        let mut headers =
                            vec![("Content-Type".to_string(), "text/event-stream".to_string())];
                        headers.extend(up_mcp_headers);
                        HttpResponse {
                            status: http_status,
                            reason: "OK".to_string(),
                            headers,
                            body: sse_body,
                        }
                    } else {
                        HttpResponse::json(http_status, raw_payload.into_bytes(), up_mcp_headers)
                    }
                }
                Err(resp) => resp.without_hop_by_hop_headers(),
            }
        }
    }
}

fn collect_forward_mcp_headers(req: &HttpRequest) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (low_key, wire_name) in [
        ("mcp-session-id", "Mcp-Session-Id"),
        ("mcp-protocol-version", "MCP-Protocol-Version"),
    ] {
        if let Some(v) = req.headers.get(low_key) {
            out.push((wire_name.to_string(), v.clone()));
        }
    }
    out
}

fn extract_upstream_mcp_headers(resp: &HttpResponse) -> Vec<(String, String)> {
    let mut out = Vec::new();
    for (low_key, wire_name) in [
        ("mcp-session-id", "Mcp-Session-Id"),
        ("mcp-protocol-version", "MCP-Protocol-Version"),
    ] {
        if let Some(v) = resp.header(low_key) {
            out.push((wire_name.to_string(), v.to_string()));
        }
    }
    out
}

fn forward_notification_if_live(
    req: &HttpRequest,
    raw_body: &[u8],
    state: &SharedState,
) -> Vec<(String, String)> {
    let upstream = match &state.mode {
        ServerMode::Record { upstream, .. } | ServerMode::LiveProxy { upstream, .. } => upstream,
        ServerMode::Replay => return Vec::new(),
    };
    let fwd = collect_forward_mcp_headers(req);
    let hdr_refs: Vec<(&str, &str)> = fwd.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();
    if let Ok(up_resp) = http_client_post_json(upstream, raw_body, &hdr_refs) {
        extract_upstream_mcp_headers(&up_resp)
    } else {
        Vec::new()
    }
}

fn evaluate_rpc_request(
    rpc_req: &JsonRpcRequest,
    now_ms: u64,
    mcp_headers: &[(String, String)],
    state: &SharedState,
) -> Result<(SessionDispatch, Vec<(String, String)>), HttpResponse> {
    let hdr_refs: Vec<(&str, &str)> = mcp_headers
        .iter()
        .map(|(k, v)| (k.as_str(), v.as_str()))
        .collect();

    match &state.mode {
        ServerMode::Replay => {
            let mut guard = state
                .session
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            Ok((guard.handle_request(rpc_req, now_ms), Vec::new()))
        }
        ServerMode::Record { upstream, .. } => {
            let raw =
                serde_json::to_vec(rpc_req).map_err(|e| HttpResponse::text(500, e.to_string()))?;
            let up_resp = http_client_post_json(upstream, &raw, &hdr_refs)
                .map_err(|e| HttpResponse::text(502, format!("upstream error: {e}")))?;
            let up_mcp = extract_upstream_mcp_headers(&up_resp);
            if let Some(JsonRpcMessage::Response(parsed_resp)) =
                extract_jsonrpc_from_http_response(&up_resp)
            {
                let mut rec = state
                    .recorder
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                record_pair(&mut rec, rpc_req, &parsed_resp);
                return Ok((
                    SessionDispatch::JsonRpc {
                        http_status: up_resp.status,
                        retry_after_ms: None,
                        etag: None,
                        response: parsed_resp,
                        fault_state: crate::fault::FaultState::Healthy,
                    },
                    up_mcp,
                ));
            }
            Err(up_resp.without_hop_by_hop_headers())
        }
        ServerMode::LiveProxy { upstream, .. } => {
            let raw =
                serde_json::to_vec(rpc_req).map_err(|e| HttpResponse::text(500, e.to_string()))?;

            if rpc_req.method != "tools/call" {
                let up_resp = http_client_post_json(upstream, &raw, &hdr_refs)
                    .map_err(|e| HttpResponse::text(502, format!("upstream error: {e}")))?;
                let up_mcp = extract_upstream_mcp_headers(&up_resp);
                if let Some(JsonRpcMessage::Response(parsed_resp)) =
                    extract_jsonrpc_from_http_response(&up_resp)
                {
                    let mut rec = state
                        .recorder
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    record_pair(&mut rec, rpc_req, &parsed_resp);
                    if rpc_req.method == "initialize" {
                        if let Some(ref res) = parsed_resp.result {
                            let mut sess = state
                                .session
                                .lock()
                                .unwrap_or_else(std::sync::PoisonError::into_inner);
                            sess.update_initialize_result(res.clone());
                        }
                    } else if rpc_req.method == "tools/list" {
                        // Refresh tool schemas in-place WITHOUT wiping session invariants or ledger!
                        let discovered = rec.clone().finish().tools;
                        let mut sess = state
                            .session
                            .lock()
                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                        sess.update_tools(discovered);
                    }
                    return Ok((
                        SessionDispatch::JsonRpc {
                            http_status: up_resp.status,
                            retry_after_ms: None,
                            etag: None,
                            response: parsed_resp,
                            fault_state: crate::fault::FaultState::Healthy,
                        },
                        up_mcp,
                    ));
                }
                return Err(up_resp.without_hop_by_hop_headers());
            }

            let tool_name = rpc_req
                .params
                .as_ref()
                .and_then(|p| p.get("name"))
                .and_then(Value::as_str)
                .unwrap_or("");
            let args = rpc_req
                .params
                .as_ref()
                .and_then(|p| p.get("arguments"))
                .cloned()
                .unwrap_or_else(|| json!({}));

            // Serialize live tools/call begin -> upstream -> complete atomically (eliminates preview/commit race).
            let _gate = state
                .live_call_gate
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);

            let plan = {
                let mut sess = state
                    .session
                    .lock()
                    .unwrap_or_else(std::sync::PoisonError::into_inner);
                sess.begin_live_tool_call(rpc_req.id.clone(), tool_name, &args, now_ms)
            };

            match plan {
                LiveCallPlan::ShortCircuit(d) => Ok((d, Vec::new())),
                LiveCallPlan::ForwardToUpstream(pending) => {
                    let (upstream_outcome, up_mcp) =
                        match http_client_post_json(upstream, &raw, &hdr_refs) {
                            Ok(up_resp) => {
                                let up_mcp = extract_upstream_mcp_headers(&up_resp);
                                match extract_jsonrpc_from_http_response(&up_resp) {
                                    Some(JsonRpcMessage::Response(parsed_resp)) => {
                                        let mut rec = state
                                            .recorder
                                            .lock()
                                            .unwrap_or_else(std::sync::PoisonError::into_inner);
                                        record_pair(&mut rec, rpc_req, &parsed_resp);
                                        if let Some(res) = parsed_resp.result {
                                            (Ok(res), up_mcp)
                                        } else if let Some(err) = parsed_resp.error {
                                            (Err(err), up_mcp)
                                        } else {
                                            (
                                                Err(JsonRpcError::new(
                                                    McpErrorCode::INTERNAL_ERROR,
                                                    "upstream response omitted result and error",
                                                    Some(json!({"status": up_resp.status})),
                                                )),
                                                up_mcp,
                                            )
                                        }
                                    }
                                    _ => (
                                        Err(JsonRpcError::new(
                                            McpErrorCode::GATEWAY_ERROR,
                                            format!(
                                                "upstream returned non-JSON-RPC HTTP {}",
                                                up_resp.status
                                            ),
                                            Some(json!({"status": up_resp.status})),
                                        )),
                                        up_mcp,
                                    ),
                                }
                            }
                            Err(e) => (
                                Err(JsonRpcError::new(
                                    McpErrorCode::GATEWAY_ERROR,
                                    format!("upstream error: {e}"),
                                    Some(json!({"status": 502})),
                                )),
                                Vec::new(),
                            ),
                        };

                    let mut sess = state
                        .session
                        .lock()
                        .unwrap_or_else(std::sync::PoisonError::into_inner);
                    Ok((
                        sess.complete_live_tool_call(pending, upstream_outcome),
                        up_mcp,
                    ))
                }
            }
        }
    }
}

fn build_fault_headers(retry_after_ms: Option<u64>, etag: Option<&str>) -> Vec<(String, String)> {
    let mut extra = Vec::new();
    if let Some(ms) = retry_after_ms {
        let secs = ms.div_ceil(1000).max(1);
        extra.push(("Retry-After".to_string(), secs.to_string()));
        extra.push(("X-Retry-After-Ms".to_string(), ms.to_string()));
    }
    if let Some(tag) = etag {
        if let Ok(safe) = sanitize_header_value(tag) {
            extra.push(("ETag".to_string(), safe));
        }
    }
    extra
}

fn extract_http_time_ms(req: &HttpRequest, rpc_req: &JsonRpcRequest, started: Instant) -> u64 {
    if let Some(hdr) = req
        .headers
        .get("x-chaos-virtual-time-ms")
        .and_then(|s| s.parse::<u64>().ok())
    {
        return hdr;
    }
    if let Some(vt) = extract_virtual_time_ms(rpc_req) {
        return vt;
    }
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

fn extract_query_param(query: &str, name: &str) -> Option<String> {
    for pair in query.split('&') {
        if let Some((k, v)) = pair.split_once('=') {
            if k == name {
                return Some(v.to_string());
            }
        }
    }
    None
}

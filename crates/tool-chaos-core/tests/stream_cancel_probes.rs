use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Cursor, Write};
use std::net::TcpStream;
use std::thread;
use std::time::Duration;
use tool_chaos_core::fault::{ExpectedResolution, FaultSchedule};
use tool_chaos_core::invariants::InvariantConfig;
use tool_chaos_core::protocol::{
    extract_cancelled_request_id, extract_progress_token, JsonRpcId, JsonRpcMessage,
    JsonRpcNotification, JsonRpcRequest, McpErrorCode, METHOD_CANCELLED, METHOD_PROGRESS,
};
use tool_chaos_core::proxy::http::read_http_response;
use tool_chaos_core::proxy::sse::{SseProxyConfig, SseProxyHandle, StreamChaosProfile};
use tool_chaos_core::proxy::stdio::{
    run_stdio_proxy_with_timeout, run_stdio_replay, StdioProxyOptions,
};
use tool_chaos_core::proxy::{ClientScope, InFlightCancelTracker, MAX_IN_FLIGHT_REQUESTS};
use tool_chaos_core::session::ChaosSession;
use tool_chaos_core::stream_probe::{
    run_stream_probe_suite, NaiveStreamClient, ProbeTransportFilter,
};
use tool_chaos_core::suite::demo_ops_cassette;

fn raw_post(
    addr: std::net::SocketAddr,
    path: &str,
    accept: &str,
    body: &[u8],
    extra: &[(&str, &str)],
) -> TcpStream {
    let mut s = TcpStream::connect(addr).expect("connect");
    let _ = s.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = s.set_write_timeout(Some(Duration::from_secs(5)));
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nAccept: {accept}\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in extra {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    s.write_all(req.as_bytes()).expect("write hdr");
    s.write_all(body).expect("write body");
    s.flush().expect("flush");
    s
}

fn open_sse_session(addr: std::net::SocketAddr) -> (String, BufReader<TcpStream>) {
    let mut s = TcpStream::connect(addr).expect("connect /sse");
    let _ = s.set_read_timeout(Some(Duration::from_secs(3)));
    let req = format!(
        "GET /sse HTTP/1.1\r\nHost: {addr}\r\nAccept: text/event-stream\r\nConnection: keep-alive\r\n\r\n"
    );
    s.write_all(req.as_bytes()).expect("write GET /sse");
    s.flush().expect("flush GET /sse");

    let mut br = BufReader::new(s);
    // Read HTTP headers
    loop {
        let mut line = String::new();
        let n = br.read_line(&mut line).expect("read header line");
        assert!(n > 0, "unexpected EOF in SSE headers");
        if line == "\r\n" || line == "\n" {
            break;
        }
    }
    // Read initial endpoint event
    let mut session_id = None;
    for _ in 0..6 {
        let mut line = String::new();
        let n = br.read_line(&mut line).expect("read endpoint line");
        if n == 0 {
            break;
        }
        if let Some(rest) = line.trim().strip_prefix("data: /message?sessionId=") {
            session_id = Some(rest.trim().to_string());
        }
        if line.trim().is_empty() && session_id.is_some() {
            break;
        }
    }
    (session_id.expect("parsed sessionId"), br)
}

#[test]
fn stream_probe_suite_passes_all_ten_probes_deterministically() {
    let r1 = run_stream_probe_suite(20_261_223, ProbeTransportFilter::All, true);
    let r2 = run_stream_probe_suite(20_261_223, ProbeTransportFilter::All, true);
    assert_eq!(r1, r2);
    assert_eq!(r1.deterministic_sha256, r2.deterministic_sha256);
    assert_eq!(r1.total_probes, 10);
    assert_eq!(
        r1.resilient_passed, 10,
        "resilient stream client must pass all 10 probes: {:?}",
        r1.probes
    );
    assert_eq!(r1.resilient_failed, 0);
    assert_eq!(
        r1.naive_passed, 0,
        "naive stream client must fail all 10 live chaos probes: {:?}",
        r1.probes
    );
    assert_eq!(r1.naive_failed, 10);

    let sse_only = run_stream_probe_suite(20_261_223, ProbeTransportFilter::Sse, true);
    assert_eq!(sse_only.total_probes, 5);
    assert_eq!(sse_only.resilient_passed, 5);
    assert_eq!(sse_only.naive_failed, 5);

    let stdio_only = run_stream_probe_suite(20_261_223, ProbeTransportFilter::Stdio, true);
    assert_eq!(stdio_only.total_probes, 5);
    assert_eq!(stdio_only.resilient_passed, 5);
    assert_eq!(stdio_only.naive_failed, 5);
}

#[test]
fn cancel_tracker_enforces_mcp_rules_and_in_flight_bound_without_eviction() {
    let mut tracker = InFlightCancelTracker::new();
    let scope = ClientScope::SingleClient;

    // 1. Unknown-ID cancellation is ignored and does NOT poison future ID 42.
    assert!(!tracker.handle_client_cancel(&scope, &JsonRpcId::Number(42)));
    assert_eq!(tracker.cancelled_len(), 0);
    assert!(tracker
        .register_in_flight(scope.clone(), JsonRpcId::Number(42), "tools/call")
        .is_ok());
    assert!(
        !tracker.complete_request(&scope, &JsonRpcId::Number(42)),
        "pre-sent cancel for unknown ID must not poison subsequent request"
    );

    // 2. initialize cancellation MUST be ignored per MCP specification.
    assert!(tracker
        .register_in_flight(scope.clone(), JsonRpcId::Number(1), "initialize")
        .is_ok());
    assert!(!tracker.handle_client_cancel(&scope, &JsonRpcId::Number(1)));
    assert!(!tracker.complete_request(&scope, &JsonRpcId::Number(1)));

    // 3. Type-exact JSON-RPC ID matching: "1" != 1.
    assert!(tracker
        .register_in_flight(scope.clone(), JsonRpcId::Number(1), "tools/call")
        .is_ok());
    assert!(tracker
        .register_in_flight(
            scope.clone(),
            JsonRpcId::String("1".to_string()),
            "tools/call"
        )
        .is_ok());
    assert!(tracker.handle_client_cancel(&scope, &JsonRpcId::String("1".to_string())));
    assert!(
        !tracker.complete_request(&scope, &JsonRpcId::Number(1)),
        "cancelling string \"1\" must not suppress numeric 1"
    );
    assert!(tracker.complete_request(&scope, &JsonRpcId::String("1".to_string())));

    // 4. Flood of > 1,024 unknown cancels cannot evict a real cancelled in-flight ID.
    assert!(tracker
        .register_in_flight(scope.clone(), JsonRpcId::Number(7), "tools/call")
        .is_ok());
    assert!(tracker.handle_client_cancel(&scope, &JsonRpcId::Number(7)));
    for bogus in 10_000..11_500 {
        assert!(!tracker.handle_client_cancel(&scope, &JsonRpcId::Number(bogus)));
    }
    assert_eq!(tracker.cancelled_len(), 1);
    assert!(
        tracker.complete_request(&scope, &JsonRpcId::Number(7)),
        "real cancelled ID must survive >1024 bogus cancel flood"
    );

    // 5. At MAX_IN_FLIGHT_REQUESTS (1024), reject new requests without evicting existing entries.
    for i in 0..MAX_IN_FLIGHT_REQUESTS {
        assert!(tracker
            .register_in_flight(scope.clone(), JsonRpcId::Number(i as i64), "tools/call")
            .is_ok());
    }
    assert_eq!(tracker.in_flight_len(), MAX_IN_FLIGHT_REQUESTS);
    assert!(
        tracker
            .register_in_flight(scope.clone(), JsonRpcId::Number(999_999), "tools/call")
            .is_err(),
        "1025th concurrent in-flight request must be rejected"
    );
    assert_eq!(tracker.in_flight_len(), MAX_IN_FLIGHT_REQUESTS);
    // Entry 0 must still be present (not evicted!) and cancellable.
    assert!(tracker.handle_client_cancel(&scope, &JsonRpcId::Number(0)));
    assert!(tracker.complete_request(&scope, &JsonRpcId::Number(0)));
    assert_eq!(tracker.in_flight_len(), MAX_IN_FLIGHT_REQUESTS - 1);
    // Now a slot is free and 999_999 succeeds.
    assert!(tracker
        .register_in_flight(scope, JsonRpcId::Number(999_999), "tools/call")
        .is_ok());
}

#[test]
fn two_sse_sessions_using_same_id_1_have_isolated_cancellations() {
    let profile = StreamChaosProfile {
        replay_delay_ms: 180,
        ..StreamChaosProfile::default()
    };
    let proxy = SseProxyHandle::start_replay_with_profile(
        SseProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            cassette: demo_ops_cassette(),
            schedule: FaultSchedule::named("clean", vec![], ExpectedResolution::MustRecover),
            seed: 42,
            invariants: InvariantConfig::default(),
            baseline_healthy_calls: 2,
        },
        profile,
    )
    .expect("start replay proxy");
    let addr = proxy.addr();

    let (sid_a, mut stream_a) = open_sse_session(addr);
    let (sid_b, mut stream_b) = open_sse_session(addr);
    assert_ne!(sid_a, sid_b);

    let req_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "tools/call",
        "params": {
            "name": "search_orders",
            "arguments": {"query": "priority"}
        }
    }))
    .unwrap();

    let (tx_a, rx_a) = std::sync::mpsc::channel();
    let (tx_b, rx_b) = std::sync::mpsc::channel();
    let path_a = format!("/message?sessionId={sid_a}");
    let path_b = format!("/message?sessionId={sid_b}");
    let body_a = req_body.clone();
    let body_b = req_body;

    let th_a = thread::spawn(move || {
        let mut s = raw_post(addr, &path_a, "application/json", &body_a, &[]);
        let _ = tx_a.send(());
        read_http_response(&mut s).expect("resp A")
    });
    let th_b = thread::spawn(move || {
        let mut s = raw_post(addr, &path_b, "application/json", &body_b, &[]);
        let _ = tx_b.send(());
        read_http_response(&mut s).expect("resp B")
    });

    rx_a.recv_timeout(Duration::from_secs(2)).expect("sent A");
    rx_b.recv_timeout(Duration::from_secs(2)).expect("sent B");
    thread::sleep(Duration::from_millis(40));

    // Session A cancels ID 1; Session B does NOT cancel ID 1.
    let cancel_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "method": METHOD_CANCELLED,
        "params": {"requestId": 1, "reason": "session A cancelled"}
    }))
    .unwrap();
    let mut cs = raw_post(
        addr,
        &format!("/message?sessionId={sid_a}"),
        "application/json",
        &cancel_body,
        &[],
    );
    let cancel_resp = read_http_response(&mut cs).expect("cancel resp");
    assert_eq!(cancel_resp.status, 202);

    let post_a = th_a.join().expect("join A");
    let post_b = th_b.join().expect("join B");
    assert_eq!(post_a.status, 202);
    assert_eq!(post_b.status, 202);

    // Session B MUST receive its JSON-RPC response for ID 1 on its SSE stream!
    let mut b_payload: Option<String> = None;
    for _ in 0..8 {
        let mut line = String::new();
        let n = stream_b.read_line(&mut line).expect("read B");
        if n == 0 {
            break;
        }
        if let Some(data) = line.trim().strip_prefix("data:") {
            b_payload = Some(data.trim().to_string());
            break;
        }
    }
    let b_msg = JsonRpcMessage::parse_line(b_payload.as_deref().expect("session B SSE data"))
        .expect("valid JSON-RPC on B");
    match b_msg {
        JsonRpcMessage::Response(resp) => {
            assert_eq!(resp.id, JsonRpcId::Number(1));
            assert!(resp.result.is_some());
        }
        other => panic!("expected response on session B, got {other:?}"),
    }

    // Session A MUST NOT receive a ghost response (read timeout on idle SSE stream).
    let _ = stream_a
        .get_ref()
        .set_read_timeout(Some(Duration::from_millis(120)));
    let mut a_line = String::new();
    let a_read = stream_a.read_line(&mut a_line);
    assert!(
        a_read.is_err() || a_line.trim().is_empty(),
        "cancelled session A must not receive a ghost response, got: {a_line:?}"
    );

    let report = proxy.shutdown();
    assert_eq!(
        report.suppressed_ghost_responses, 1,
        "exactly session A's response must be suppressed"
    );
}

#[test]
fn progress_token_guard_profile_sse_selection_and_opt_in_lsp_error() {
    // 1. Default profile keeps JSON response for Accept: application/json, text/event-stream
    let default_proxy = SseProxyHandle::start_replay(SseProxyConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        cassette: demo_ops_cassette(),
        schedule: FaultSchedule::named("clean", vec![], ExpectedResolution::MustRecover),
        seed: 7,
        invariants: InvariantConfig::default(),
        baseline_healthy_calls: 1,
    })
    .expect("default proxy");
    let body_no_tok = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 10,
        "method": "tools/call",
        "params": {"name": "search_orders", "arguments": {"query": "priority"}}
    }))
    .unwrap();
    let mut s_def = raw_post(
        default_proxy.addr(),
        "/mcp",
        "application/json, text/event-stream",
        &body_no_tok,
        &[],
    );
    let r_def = read_http_response(&mut s_def).expect("default resp");
    assert!(r_def
        .header("content-type")
        .is_some_and(|ct| ct.contains("application/json")));
    let _ = default_proxy.shutdown();

    // 2. Profile with force_sse_response + progress_events_per_call emits progress ONLY with progressToken
    let sse_proxy = SseProxyHandle::start_replay_with_profile(
        SseProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            cassette: demo_ops_cassette(),
            schedule: FaultSchedule::named("clean", vec![], ExpectedResolution::MustRecover),
            seed: 7,
            invariants: InvariantConfig::default(),
            baseline_healthy_calls: 2,
        },
        StreamChaosProfile {
            force_sse_response: true,
            progress_events_per_call: 3,
            ..StreamChaosProfile::default()
        },
    )
    .expect("sse profile proxy");

    // Without progressToken -> SSE response with ZERO notifications/progress frames
    let mut s_no = raw_post(
        sse_proxy.addr(),
        "/mcp",
        "application/json, text/event-stream",
        &body_no_tok,
        &[],
    );
    let r_no = read_http_response(&mut s_no).expect("no-token resp");
    assert!(r_no
        .header("content-type")
        .is_some_and(|ct| ct.contains("text/event-stream")));
    let text_no = String::from_utf8_lossy(&r_no.body);
    assert!(
        !text_no.contains(METHOD_PROGRESS),
        "must not emit progress notifications without progressToken: {text_no}"
    );

    // With progressToken -> 3 strictly increasing progress frames then final response
    let body_with_tok = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 11,
        "method": "tools/call",
        "params": {
            "name": "search_orders",
            "arguments": {"query": "priority"},
            "_meta": {"progressToken": "pt-11"}
        }
    }))
    .unwrap();
    let mut s_yes = raw_post(
        sse_proxy.addr(),
        "/mcp",
        "application/json, text/event-stream",
        &body_with_tok,
        &[],
    );
    let r_yes = read_http_response(&mut s_yes).expect("token resp");
    let text_yes = String::from_utf8_lossy(&r_yes.body);
    let progress_count = text_yes.matches(METHOD_PROGRESS).count();
    assert_eq!(progress_count, 3);
    let _ = sse_proxy.shutdown();

    // 3. Opt-in LSP -32800 cancellation error mode
    let lsp_proxy = SseProxyHandle::start_replay_with_profile(
        SseProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            cassette: demo_ops_cassette(),
            schedule: FaultSchedule::named("clean", vec![], ExpectedResolution::MustRecover),
            seed: 7,
            invariants: InvariantConfig::default(),
            baseline_healthy_calls: 1,
        },
        StreamChaosProfile {
            replay_delay_ms: 150,
            emit_lsp_cancelled_error: true,
            ..StreamChaosProfile::default()
        },
    )
    .expect("lsp proxy");
    let addr = lsp_proxy.addr();
    let (sent_tx, sent_rx) = std::sync::mpsc::channel();
    let call_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 88,
        "method": "tools/call",
        "params": {"name": "search_orders", "arguments": {"query": "priority"}}
    }))
    .unwrap();
    let th = thread::spawn(move || {
        let mut s = raw_post(
            addr,
            "/mcp",
            "application/json",
            &call_body,
            &[("Mcp-Session-Id", "lsp-sess")],
        );
        let _ = sent_tx.send(());
        read_http_response(&mut s).expect("lsp resp")
    });
    sent_rx.recv_timeout(Duration::from_secs(2)).expect("sent");
    thread::sleep(Duration::from_millis(35));
    let cancel_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "method": METHOD_CANCELLED,
        "params": {"requestId": 88}
    }))
    .unwrap();
    let mut cs = raw_post(
        addr,
        "/mcp",
        "application/json",
        &cancel_body,
        &[("Mcp-Session-Id", "lsp-sess")],
    );
    let _ = read_http_response(&mut cs);
    let resp = th.join().expect("join lsp");
    let parsed: Value = serde_json::from_slice(&resp.body).expect("json");
    assert_eq!(parsed["error"]["code"], McpErrorCode::LSP_REQUEST_CANCELLED);
    let rep = lsp_proxy.shutdown();
    assert_eq!(rep.suppressed_ghost_responses, 1);

    // 4. Protocol helper checks
    let n_str = JsonRpcNotification::new(METHOD_CANCELLED, Some(json!({"requestId": "1"})));
    let n_num = JsonRpcNotification::new(METHOD_CANCELLED, Some(json!({"requestId": 1})));
    assert_ne!(
        extract_cancelled_request_id(&n_str),
        extract_cancelled_request_id(&n_num)
    );
    let req_pt = JsonRpcRequest::new(
        JsonRpcId::Number(1),
        "tools/call",
        Some(json!({"_meta": {"progressToken": 5}})),
    );
    assert_eq!(extract_progress_token(&req_pt), Some(json!(5)));
}

#[test]
fn stdio_replay_and_live_relay_cancel_rules_and_server_cancel_passthrough() {
    // Unknown pre-cancel in stdio replay must NOT poison ID 1.
    let mut session = ChaosSession::new(
        demo_ops_cassette(),
        FaultSchedule::named("clean", vec![], ExpectedResolution::MustRecover),
        42,
        InvariantConfig::default(),
        1,
    );
    let lines = [
        json!({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":1}}),
        json!({"jsonrpc":"2.0","id":1,"method":"ping"}),
    ];
    let raw = lines
        .iter()
        .map(|v| v.to_string())
        .collect::<Vec<_>>()
        .join("\n")
        + "\n";
    let mut reader = BufReader::new(Cursor::new(raw.as_bytes()));
    let mut out = Vec::new();
    let rep = run_stdio_replay(&mut reader, &mut out, &mut session, None, false).expect("replay");
    assert_eq!(rep.suppressed_ghost_responses, 0);
    let out_str = String::from_utf8(out).expect("utf8");
    assert!(out_str.contains("\"id\":1"));

    // Live stdio relay: server-originated notifications/cancelled passes through untracked
    // and does NOT suppress client request ID 5; client-originated cancel IS forwarded upstream
    // and suppresses the late ghost response for in-flight ID 6!
    let py_server = r#"
import json, sys, time
cancel_seen = False
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    if msg.get("method") == "notifications/cancelled":
        cancel_seen = True
        continue
    rid = msg.get("id")
    if rid == 5:
        # Server-originated cancel notification before normal response
        print(json.dumps({"jsonrpc":"2.0","method":"notifications/cancelled","params":{"requestId":5}}), flush=True)
        print(json.dumps({"jsonrpc":"2.0","id":5,"result":{"ok":"five"}}), flush=True)
    elif rid == 6:
        time.sleep(0.12)
        print(json.dumps({"jsonrpc":"2.0","id":6,"result":{"ghost":True,"cancel_seen":cancel_seen}}), flush=True)
    elif rid == 7:
        print(json.dumps({"jsonrpc":"2.0","id":7,"result":{"cancel_forwarded":cancel_seen}}), flush=True)
"#;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let mut client = TcpStream::connect(addr).expect("connect");
    let (srv_sock, _) = listener.accept().expect("accept");

    let cmd = vec![
        "python3".to_string(),
        "-u".to_string(),
        "-c".to_string(),
        py_server.to_string(),
    ];
    let proxy_thread = thread::spawn(move || {
        let mut out_buf = Vec::new();
        let rep = run_stdio_proxy_with_timeout(
            BufReader::new(srv_sock),
            &mut out_buf,
            StdioProxyOptions {
                upstream_cmd: &cmd,
                schedule: FaultSchedule::named("clean", vec![], ExpectedResolution::MustRecover),
                seed: 1,
                invariants: InvariantConfig::default(),
                baseline_healthy_calls: 1,
                cassette_out: None,
                report_out: None,
                enforce_invariants: false,
            },
            Duration::from_secs(5),
        )
        .expect("run live stdio proxy");
        (String::from_utf8(out_buf).expect("utf8"), rep)
    });

    // Request 5: server emits server-originated cancel, then responds -> client MUST get id 5
    writeln!(client, r#"{{"jsonrpc":"2.0","id":5,"method":"ping"}}"#).unwrap();
    client.flush().unwrap();
    thread::sleep(Duration::from_millis(60));

    // Request 6: client cancels while in flight -> proxy forwards cancel upstream & suppresses ghost reply
    writeln!(client, r#"{{"jsonrpc":"2.0","id":6,"method":"ping"}}"#).unwrap();
    client.flush().unwrap();
    thread::sleep(Duration::from_millis(25));
    writeln!(
        client,
        r#"{{"jsonrpc":"2.0","method":"notifications/cancelled","params":{{"requestId":6}}}}"#
    )
    .unwrap();
    client.flush().unwrap();
    thread::sleep(Duration::from_millis(160));

    // Request 7: confirms upstream received the forwarded cancel notification
    writeln!(client, r#"{{"jsonrpc":"2.0","id":7,"method":"ping"}}"#).unwrap();
    client.flush().unwrap();
    drop(client);

    let (out_text, live_rep) = proxy_thread.join().expect("join proxy");
    assert_eq!(live_rep.suppressed_ghost_responses, 1);
    let parsed_lines: Vec<Value> = out_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid JSON line"))
        .collect();
    assert!(
        parsed_lines
            .iter()
            .any(|v| v.get("id") == Some(&json!(5)) && v["result"]["ok"] == "five"),
        "server-originated cancel must not suppress id 5: {out_text}"
    );
    assert!(
        !parsed_lines.iter().any(|v| v.get("id") == Some(&json!(6))),
        "cancelled id 6 ghost response must be suppressed: {out_text}"
    );
    assert!(
        parsed_lines
            .iter()
            .any(|v| v.get("id") == Some(&json!(7)) && v["result"]["cancel_forwarded"] == true),
        "client cancel must be forwarded upstream: {out_text}"
    );
}

#[test]
fn stdio_pipelined_cancel_for_queued_request_preserves_order_and_suppresses_response() {
    let py_server = r#"
import json, sys, time
events = []
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    msg = json.loads(line)
    if msg.get("method") == "notifications/cancelled":
        events.append(["cancel", msg.get("params", {}).get("requestId")])
        continue
    rid = msg.get("id")
    events.append(["req", rid])
    if rid == 5:
        time.sleep(0.12)
        print(json.dumps({"jsonrpc": "2.0", "id": 5, "result": {"ok": "five"}}), flush=True)
    elif rid == 6:
        time.sleep(0.05)
        print(json.dumps({"jsonrpc": "2.0", "id": 6, "result": {"ghost": True}}), flush=True)
    elif rid == 7:
        print(json.dumps({"jsonrpc": "2.0", "id": 7, "result": {"events": events}}), flush=True)
"#;
    let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let mut client = TcpStream::connect(addr).expect("connect");
    let (srv_sock, _) = listener.accept().expect("accept");

    let cmd = vec![
        "python3".to_string(),
        "-u".to_string(),
        "-c".to_string(),
        py_server.to_string(),
    ];
    let proxy_thread = thread::spawn(move || {
        let mut out_buf = Vec::new();
        let rep = run_stdio_proxy_with_timeout(
            BufReader::new(srv_sock),
            &mut out_buf,
            StdioProxyOptions {
                upstream_cmd: &cmd,
                schedule: FaultSchedule::named("clean", vec![], ExpectedResolution::MustRecover),
                seed: 1,
                invariants: InvariantConfig::default(),
                baseline_healthy_calls: 1,
                cassette_out: None,
                report_out: None,
                enforce_invariants: false,
            },
            Duration::from_secs(5),
        )
        .expect("run pipelined live stdio proxy");
        (String::from_utf8(out_buf).expect("utf8"), rep)
    });

    // Pipeline ping 5, ping 6, and cancel 6 together while ping 5 is in flight.
    writeln!(client, r#"{{"jsonrpc":"2.0","id":5,"method":"ping"}}"#).unwrap();
    writeln!(client, r#"{{"jsonrpc":"2.0","id":6,"method":"ping"}}"#).unwrap();
    writeln!(
        client,
        r#"{{"jsonrpc":"2.0","method":"notifications/cancelled","params":{{"requestId":6}}}}"#
    )
    .unwrap();
    writeln!(client, r#"{{"jsonrpc":"2.0","id":7,"method":"ping"}}"#).unwrap();
    client.flush().unwrap();
    drop(client);

    let (out_text, live_rep) = proxy_thread.join().expect("join proxy");
    assert_eq!(
        live_rep.suppressed_ghost_responses, 1,
        "queued cancelled request 6 must be suppressed: {out_text}"
    );
    let parsed_lines: Vec<Value> = out_text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| serde_json::from_str(l).expect("valid JSON line"))
        .collect();
    assert!(
        parsed_lines
            .iter()
            .any(|v| v.get("id") == Some(&json!(5)) && v["result"]["ok"] == "five"),
        "response 5 must arrive: {out_text}"
    );
    assert!(
        !parsed_lines.iter().any(|v| v.get("id") == Some(&json!(6))),
        "cancelled queued request 6 response must be suppressed: {out_text}"
    );
    let resp7 = parsed_lines
        .iter()
        .find(|v| v.get("id") == Some(&json!(7)))
        .expect("response 7 must arrive");
    assert_eq!(
        resp7["result"]["events"],
        json!([["req", 5], ["req", 6], ["cancel", 6], ["req", 7]]),
        "cancel 6 must never be reordered ahead of ping 6"
    );
}

#[test]
fn sse_emit_ghost_after_cancel_delivers_ghost_without_counting_as_suppressed() {
    // 1. Streamable HTTP /mcp with emit_ghost_after_cancel = true
    let mcp_proxy = SseProxyHandle::start_replay_with_profile(
        SseProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            cassette: demo_ops_cassette(),
            schedule: FaultSchedule::named("clean", vec![], ExpectedResolution::MustRecover),
            seed: 19,
            invariants: InvariantConfig::default(),
            baseline_healthy_calls: 1,
        },
        StreamChaosProfile {
            replay_delay_ms: 180,
            emit_ghost_after_cancel: true,
            ..StreamChaosProfile::default()
        },
    )
    .expect("start mcp ghost proxy");
    let mcp_addr = mcp_proxy.addr();
    let call_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 91,
        "method": "tools/call",
        "params": {"name": "search_orders", "arguments": {"query": "priority"}}
    }))
    .unwrap();
    let cancel_body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "method": METHOD_CANCELLED,
        "params": {"requestId": 91}
    }))
    .unwrap();

    let (sent_tx, sent_rx) = std::sync::mpsc::channel();
    let req_body = call_body.clone();
    let th = thread::spawn(move || {
        let mut s = raw_post(
            mcp_addr,
            "/mcp",
            "application/json",
            &req_body,
            &[("Mcp-Session-Id", "ghost-mcp-sess")],
        );
        let _ = sent_tx.send(());
        read_http_response(&mut s).expect("ghost mcp response")
    });
    sent_rx.recv_timeout(Duration::from_secs(2)).expect("sent");
    thread::sleep(Duration::from_millis(35));
    let mut cs = raw_post(
        mcp_addr,
        "/mcp",
        "application/json",
        &cancel_body,
        &[("Mcp-Session-Id", "ghost-mcp-sess")],
    );
    let cancel_resp = read_http_response(&mut cs).expect("cancel 202");
    assert_eq!(cancel_resp.status, 202);

    let ghost_resp = th.join().expect("join mcp req");
    assert_eq!(ghost_resp.status, 200);
    let parsed_ghost: Value = serde_json::from_slice(&ghost_resp.body).expect("ghost JSON");
    assert_eq!(parsed_ghost["id"], json!(91));
    assert!(
        parsed_ghost.get("result").is_some(),
        "emit_ghost_after_cancel must deliver late JSON-RPC result on /mcp: {parsed_ghost}"
    );
    let mcp_rep = mcp_proxy.shutdown();
    assert_eq!(
        mcp_rep.suppressed_ghost_responses, 0,
        "delivered ghost response on /mcp must not increment suppressed_ghost_responses"
    );

    // 2. Classic /sse + /message with emit_ghost_after_cancel = true
    let sse_proxy = SseProxyHandle::start_replay_with_profile(
        SseProxyConfig {
            listen_addr: "127.0.0.1:0".to_string(),
            cassette: demo_ops_cassette(),
            schedule: FaultSchedule::named("clean", vec![], ExpectedResolution::MustRecover),
            seed: 19,
            invariants: InvariantConfig::default(),
            baseline_healthy_calls: 1,
        },
        StreamChaosProfile {
            replay_delay_ms: 180,
            emit_ghost_after_cancel: true,
            ..StreamChaosProfile::default()
        },
    )
    .expect("start sse ghost proxy");
    let sse_addr = sse_proxy.addr();
    let (session_id, mut sse_reader) = open_sse_session(sse_addr);
    let msg_path = format!("/message?sessionId={session_id}");
    let (sent_tx2, sent_rx2) = std::sync::mpsc::channel();
    let msg_path_req = msg_path.clone();
    let req_th = thread::spawn(move || {
        let mut s = raw_post(sse_addr, &msg_path_req, "application/json", &call_body, &[]);
        let _ = sent_tx2.send(());
        read_http_response(&mut s).expect("classic /message ack")
    });
    sent_rx2
        .recv_timeout(Duration::from_secs(2))
        .expect("sent2");
    thread::sleep(Duration::from_millis(35));
    let mut cs2 = raw_post(sse_addr, &msg_path, "application/json", &cancel_body, &[]);
    let cancel_resp2 = read_http_response(&mut cs2).expect("classic cancel 202");
    assert_eq!(cancel_resp2.status, 202);
    let ack2 = req_th.join().expect("join classic req");
    assert_eq!(ack2.status, 202);

    let mut delivered_ghost = None;
    for _ in 0..10 {
        let mut line = String::new();
        let n = sse_reader.read_line(&mut line).expect("read sse ghost");
        if n == 0 {
            break;
        }
        if let Some(payload) = line.trim().strip_prefix("data: ") {
            if let Ok(val) = serde_json::from_str::<Value>(payload) {
                if val.get("id") == Some(&json!(91)) {
                    delivered_ghost = Some(val);
                    break;
                }
            }
        }
    }
    let delivered = delivered_ghost.expect("emit_ghost_after_cancel must deliver ghost on /sse");
    assert!(delivered.get("result").is_some());
    drop(sse_reader);
    let sse_rep = sse_proxy.shutdown();
    assert_eq!(
        sse_rep.suppressed_ghost_responses, 0,
        "delivered ghost response on /sse must not increment suppressed_ghost_responses"
    );
}

#[test]
fn naive_stream_client_single_read_distinguishes_whole_vs_fragmented_stdio_lines() {
    let naive = NaiveStreamClient;
    let target_id = JsonRpcId::String("utf8-check".to_string());
    let full_line = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": "utf8-check",
        "result": {"label": "€売上-stdio", "ok": true}
    }))
    .expect("serialize")
    .into_iter()
    .chain(std::iter::once(b'\n'))
    .collect::<Vec<u8>>();

    // Complete single-read payload succeeds with normal 4096-byte buffer.
    assert!(
        naive.read_stdio_single_read(Cursor::new(full_line.clone()), &target_id, "€売上-stdio"),
        "whole-line read must succeed"
    );

    // Partial first fragment fails because naive reader does not buffer until newline.
    assert!(
        !naive.read_stdio_single_read(Cursor::new(&full_line[..5]), &target_id, "€売上-stdio"),
        "partial fragment read must fail"
    );
}

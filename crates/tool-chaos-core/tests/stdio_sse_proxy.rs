use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::Duration;
use tool_chaos_core::cassette::Cassette;
use tool_chaos_core::fault::{
    ExpectedResolution, FaultRule, FaultSchedule, FaultType, TruncationCut,
};
use tool_chaos_core::invariants::InvariantConfig;
use tool_chaos_core::proxy::http::{read_http_request, HttpParseError};
use tool_chaos_core::proxy::sse::{SseProxyConfig, SseProxyHandle};
use tool_chaos_core::proxy::stdio::{read_bounded_line, run_stdio_record, run_stdio_replay};
use tool_chaos_core::proxy::{validate_loopback_bind, validate_upstream_url};
use tool_chaos_core::session::ChaosSession;
use tool_chaos_core::suite::demo_ops_cassette;

#[test]
fn proxy_security_guards_reject_non_loopback_ssrf_smuggling_and_oversized_frames() {
    // Loopback-only listen validation
    assert!(validate_loopback_bind("127.0.0.1:0").is_ok());
    assert!(validate_loopback_bind("[::1]:0").is_ok());
    assert!(validate_loopback_bind("0.0.0.0:8080").is_err());
    assert!(validate_loopback_bind("192.0.2.10:8080").is_err());

    // Upstream URL validation (SSRF & CRLF injection)
    assert!(validate_upstream_url("http://127.0.0.1:9000/mcp", false).is_ok());
    assert!(validate_upstream_url("http://localhost:9000/mcp", false).is_ok());
    assert!(validate_upstream_url("http://192.0.2.10:8080/mcp", false).is_err());
    assert!(validate_upstream_url("http://192.0.2.10:8080/mcp", true).is_ok());
    assert!(validate_upstream_url("https://127.0.0.1:9000/mcp", false).is_err());
    assert!(validate_upstream_url("http://127.0.0.1:9000/mcp\r\nX-Injected: 1", false).is_err());

    // HTTP request smuggling rejection (conflicting Content-Length + Transfer-Encoding)
    let smuggle = b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    let mut cur = Cursor::new(&smuggle[..]);
    assert!(matches!(
        read_http_request(&mut cur),
        Err(HttpParseError::BadRequest(_))
    ));

    // HTTP 413 Payload Too Large rejection on oversized Content-Length
    let huge = b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 99999999\r\n\r\n{}";
    let mut cur = Cursor::new(&huge[..]);
    assert!(matches!(
        read_http_request(&mut cur),
        Err(HttpParseError::PayloadTooLarge)
    ));

    // Valid chunked body decoding
    let chunked = b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n7\r\n{\"a\":1,\r\n6\r\n\"b\":2}\r\n0\r\n\r\n";
    let mut cur = Cursor::new(&chunked[..]);
    let parsed = read_http_request(&mut cur)
        .expect("parse chunked")
        .expect("some");
    assert_eq!(parsed.body, br#"{"a":1,"b":2}"#);

    // Bounded stdio line reader rejects newline-free stream exceeding limit
    let giant = vec![b'a'; 128];
    let mut br = BufReader::new(Cursor::new(giant));
    assert!(read_bounded_line(&mut br, 64).is_err());
}

#[test]
fn stdio_replay_enforces_faults_truncation_and_invariants_offline() {
    let cassette = demo_ops_cassette();
    let schedule = FaultSchedule::named(
        "stdio_combo",
        vec![
            FaultRule::for_tool(
                "search_orders",
                FaultType::RateLimitStorm {
                    burst_count: 1,
                    retry_after_ms: 500,
                },
            ),
            FaultRule::for_tool(
                "get_order",
                FaultType::TruncatedJsonArgs {
                    cut: TruncationCut::MidObject,
                    fail_attempts: 1,
                    permanent: false,
                },
            ),
            FaultRule::for_tool(
                "create_invoice",
                FaultType::TransientGatewayDrop {
                    http_status: 504,
                    fail_attempts: 1,
                    commit_before_drop: true,
                },
            ),
        ],
        ExpectedResolution::MustRecover,
    );

    let input_lines = [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}).to_string(),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}).to_string(),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}).to_string(),
        // 429 burst at t=0, then compliant retry at t=600
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search_orders","arguments":{"query":"q1"},"_chaos_virtual_time_ms":0}}).to_string(),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"search_orders","arguments":{"query":"q1"},"_chaos_virtual_time_ms":600}}).to_string(),
        // Truncated JSON payload (newline-terminated, non-blocking) then recovery
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"get_order","arguments":{"order_id":"ord-100"},"_chaos_virtual_time_ms":700}}).to_string(),
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"get_order","arguments":{"order_id":"ord-100"},"_chaos_virtual_time_ms":800}}).to_string(),
        // Post-exec 504 drop followed by safe idempotent replay
        json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"create_invoice","arguments":{"account_id":"acct-1","amount_cents":500,"idempotency_key":"k-stdio-1"},"_chaos_virtual_time_ms":900}}).to_string(),
        json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"create_invoice","arguments":{"account_id":"acct-1","amount_cents":500,"idempotency_key":"k-stdio-1"},"_chaos_virtual_time_ms":1000}}).to_string(),
    ]
    .join("\n")
        + "\n";

    let mut session = ChaosSession::new(cassette, schedule, 42, InvariantConfig::default(), 3);
    let mut reader = BufReader::new(Cursor::new(input_lines.as_bytes()));
    let mut output = Vec::new();
    let report = run_stdio_replay(&mut reader, &mut output, &mut session, None, true)
        .expect("resilient stdio replay passes invariant enforcement");

    assert!(report.passed);
    assert_eq!(report.duplicate_side_effects, 0);
    assert_eq!(report.retry_after_violations, 0);

    let out_str = String::from_utf8(output).expect("utf8 stdout");
    let lines: Vec<&str> = out_str.lines().collect();
    // 8 requests (notification produces 0 replies) -> 8 lines
    assert_eq!(lines.len(), 8);

    // Line index 2 -> id=3 (429 rate limited)
    let r3: Value = serde_json::from_str(lines[2]).expect("json line 3");
    assert_eq!(r3["error"]["data"]["status"], 429);
    // Line index 3 -> id=4 (200 recovered)
    let r4: Value = serde_json::from_str(lines[3]).expect("json line 4");
    assert!(r4.get("result").is_some());
    // Line index 4 -> id=5 (syntactically truncated invalid JSON, terminated with \n!)
    assert!(serde_json::from_str::<Value>(lines[4]).is_err());
    // Line index 7 -> id=8 (idempotent replay deduplicated!)
    let r8: Value = serde_json::from_str(lines[7]).expect("json line 8");
    assert_eq!(r8["result"]["idempotent_replay"], true);
}

#[test]
fn stdio_record_captures_upstream_schemas_redacts_secrets_and_replays_offline() {
    let tmp = std::env::temp_dir().join(format!("tool-chaos-stdio-rec-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    let cassette_path = tmp.join("recorded.json");

    // Tiny real upstream MCP stdio server written inline in Python
    let py_server = r#"
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    if "id" not in req:
        continue
    m = req["method"]
    rid = req["id"]
    if m == "initialize":
        resp = {"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":"2024-11-05","capabilities":{"tools":{}},"serverInfo":{"name":"mock-upstream","version":"1.0"}}}
    elif m == "tools/list":
        resp = {"jsonrpc":"2.0","id":rid,"result":{"tools":[{"name":"get_order","description":"Get demo order","inputSchema":{"type":"object","required":["order_id"],"properties":{"order_id":{"type":"string"},"api_key":{"type":"string"}}}}]}}
    elif m == "tools/call":
        args = req["params"]["arguments"]
        resp = {"jsonrpc":"2.0","id":rid,"result":{"order_id":args["order_id"],"status":"open","etag":"v1"}}
    else:
        resp = {"jsonrpc":"2.0","id":rid,"result":{}}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"#;

    let reqs = [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}).to_string(),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}).to_string(),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}).to_string(),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"get_order","arguments":{"order_id":"ord-77","api_key":"secret-live-key"}}}).to_string(),
    ]
    .join("\n")
        + "\n";

    let reader = BufReader::new(Cursor::new(reqs.into_bytes()));
    let mut out = Vec::new();
    let cmd = vec![
        "python3".to_string(),
        "-u".to_string(),
        "-c".to_string(),
        py_server.to_string(),
    ];
    let recorded = run_stdio_record(reader, &mut out, &cmd, &cassette_path).expect("record stdio");

    assert_eq!(recorded.tools.len(), 1);
    assert_eq!(recorded.tools[0].name, "get_order");
    assert_eq!(recorded.interactions.len(), 1);
    assert_eq!(recorded.interactions[0].params["api_key"], "[REDACTED]");

    // Reload from disk and verify offline replay works with upstream completely gone!
    let reloaded = Cassette::load_from_path(&cassette_path).expect("reload verified cassette");
    let mut session = ChaosSession::new(
        reloaded,
        FaultSchedule::named("clean", vec![], ExpectedResolution::MustRecover),
        1,
        InvariantConfig::default(),
        1,
    );
    let replay_in = json!({"jsonrpc":"2.0","id":9,"method":"tools/call","params":{"name":"get_order","arguments":{"order_id":"ord-77"}}})
        .to_string()
        + "\n";
    let mut r_in = BufReader::new(Cursor::new(replay_in.as_bytes()));
    let mut r_out = Vec::new();
    run_stdio_replay(&mut r_in, &mut r_out, &mut session, None, true).expect("offline replay");
    let resp: Value =
        serde_json::from_str(String::from_utf8(r_out).expect("utf8").trim()).expect("json");
    assert_eq!(resp["result"]["order_id"], "ord-77");

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn sse_proxy_streamable_http_and_classic_sse_inject_real_http_faults_without_starvation() {
    let cassette = demo_ops_cassette();
    let schedule = FaultSchedule::named(
        "sse_faults",
        vec![
            FaultRule::for_tool(
                "search_orders",
                FaultType::RateLimitStorm {
                    burst_count: 1,
                    retry_after_ms: 500,
                },
            ),
            FaultRule::for_tool(
                "update_order",
                FaultType::StaleEtag {
                    initial_version: 1,
                    concurrent_bumps: 1,
                },
            ),
        ],
        ExpectedResolution::MustRecover,
    );

    let handle = SseProxyHandle::start_replay(SseProxyConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        cassette,
        schedule,
        seed: 42,
        invariants: InvariantConfig::default(),
        baseline_healthy_calls: 3,
    })
    .expect("start loopback sse replay proxy");
    let addr = handle.addr();

    // 1. Open a long-lived classic GET /sse stream FIRST to verify non-starvation of POST requests
    let mut sse_stream = TcpStream::connect(addr).expect("connect /sse");
    sse_stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("timeout");
    sse_stream
        .write_all(b"GET /sse HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: text/event-stream\r\n\r\n")
        .expect("send GET /sse");
    let mut sse_reader = BufReader::new(sse_stream.try_clone().expect("clone sse"));

    // Read HTTP status + headers + endpoint event
    let mut endpoint_path = String::new();
    let mut line = String::new();
    for _ in 0..20 {
        line.clear();
        sse_reader.read_line(&mut line).expect("read sse line");
        if let Some(rest) = line.strip_prefix("data: ") {
            if rest.trim().starts_with("/message?sessionId=") {
                endpoint_path = rest.trim().to_string();
                break;
            }
        }
    }
    assert!(
        endpoint_path.starts_with("/message?sessionId="),
        "expected classic SSE endpoint event, got `{endpoint_path}`"
    );

    // 2. While /sse is open, send Streamable HTTP POST /mcp triggering real HTTP 429 + Retry-After
    let (st1, hdr1, body1) = raw_http_post(
        addr,
        "/mcp",
        &[("X-Chaos-Virtual-Time-Ms", "0")],
        &json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"search_orders","arguments":{"query":"x"}}}).to_string(),
    );
    assert_eq!(st1, 429, "expected HTTP 429, body={body1}");
    assert!(
        hdr1.to_ascii_lowercase().contains("retry-after:"),
        "expected Retry-After header: {hdr1}"
    );

    // Compliant retry at virtual t=600ms succeeds with HTTP 200
    let (st2, _hdr2, body2) = raw_http_post(
        addr,
        "/mcp",
        &[("X-Chaos-Virtual-Time-Ms", "600")],
        &json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"search_orders","arguments":{"query":"x"}}}).to_string(),
    );
    assert_eq!(
        st2, 200,
        "expected HTTP 200 after Retry-After, body={body2}"
    );

    // 3. Stale ETag returns real HTTP 412 + ETag header
    let (st3, hdr3, _body3) = raw_http_post(
        addr,
        "/mcp",
        &[("X-Chaos-Virtual-Time-Ms", "700")],
        &json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"update_order","arguments":{"order_id":"ord-100","status":"approved","etag":"v1"}}}).to_string(),
    );
    assert_eq!(st3, 412);
    assert!(hdr3.to_ascii_lowercase().contains("etag: v2"));

    // 4. Classic POST /message?sessionId=... delivers correlated JSON-RPC frame over open /sse stream!
    let (st_msg, _, _) = raw_http_post(
        addr,
        &endpoint_path,
        &[],
        &json!({"jsonrpc":"2.0","id":99,"method":"tools/list"}).to_string(),
    );
    assert_eq!(st_msg, 202);

    let mut sse_msg_data = String::new();
    for _ in 0..10 {
        line.clear();
        sse_reader.read_line(&mut line).expect("read sse msg");
        if let Some(rest) = line.strip_prefix("data: ") {
            sse_msg_data = rest.trim().to_string();
            break;
        }
    }
    let parsed_sse: Value = serde_json::from_str(&sse_msg_data).expect("parse SSE message JSON");
    assert_eq!(parsed_sse["id"], 99);
    assert!(parsed_sse["result"]["tools"].is_array());

    // 5. Security check over live socket: smuggling returns 400
    let mut bad = TcpStream::connect(addr).expect("connect smuggling");
    bad.set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    bad.write_all(b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n")
        .expect("write smuggling");
    let mut bad_resp = String::new();
    bad.read_to_string(&mut bad_resp).expect("read 400");
    assert!(bad_resp.starts_with("HTTP/1.1 400"), "got: {bad_resp}");

    drop(sse_reader);
    drop(sse_stream);
    let report = handle.shutdown();
    assert_eq!(report.retry_after_violations, 0);
    assert!(report.total_attempts >= 3);
}

#[test]
fn sse_record_captures_local_http_upstream_and_replays_offline() {
    // Tiny loopback mock upstream HTTP MCP server
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock upstream");
    let upstream_addr = listener.local_addr().expect("upstream addr");
    let srv = thread::spawn(move || {
        for _ in 0..3 {
            let (mut stream, _) = listener.accept().expect("accept");
            let req = read_http_request(&mut stream).expect("read").expect("some");
            let val: Value = serde_json::from_slice(&req.body).expect("json");
            let id = val["id"].clone();
            let resp_body = match val["method"].as_str().unwrap_or("") {
                "initialize" => {
                    json!({"jsonrpc":"2.0","id":id,"result":{"protocolVersion":"2024-11-05","serverInfo":{"name":"http-mock","version":"1.0"}}})
                }
                "tools/list" => {
                    json!({"jsonrpc":"2.0","id":id,"result":{"tools":[{"name":"search_orders","description":"Search","inputSchema":{"type":"object","required":["query"],"properties":{"query":{"type":"string"}}}}]}})
                }
                _ => json!({"jsonrpc":"2.0","id":id,"result":{"orders":[{"id":"o1"}]}}),
            };
            let body_bytes = serde_json::to_vec(&resp_body).expect("vec");
            let hdr = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body_bytes.len()
            );
            stream.write_all(hdr.as_bytes()).expect("hdr");
            stream.write_all(&body_bytes).expect("body");
        }
    });

    let tmp = std::env::temp_dir().join(format!("tool-chaos-sse-rec-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    let cassette_path = tmp.join("sse_recorded.json");

    let handle = SseProxyHandle::start_record(
        "127.0.0.1:0",
        &format!("http://{upstream_addr}/mcp"),
        false,
        cassette_path.clone(),
    )
    .expect("start sse record proxy");
    let proxy_addr = handle.addr();

    let (s1, _, _) = raw_http_post(
        proxy_addr,
        "/mcp",
        &[],
        &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}).to_string(),
    );
    assert_eq!(s1, 200);
    let (s2, _, _) = raw_http_post(
        proxy_addr,
        "/mcp",
        &[],
        &json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}).to_string(),
    );
    assert_eq!(s2, 200);
    let (s3, _, b3) = raw_http_post(
        proxy_addr,
        "/mcp",
        &[("Authorization", "Bearer top-secret-token")],
        &json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search_orders","arguments":{"query":"alpha"}}}).to_string(),
    );
    assert_eq!(s3, 200);
    assert!(b3.contains("\"o1\""));

    let _ = handle.shutdown();
    srv.join().expect("upstream exited cleanly");

    let recorded = Cassette::load_from_path(&cassette_path).expect("load recorded SSE cassette");
    assert_eq!(recorded.transport, "sse");
    assert_eq!(recorded.tools.len(), 1);
    assert_eq!(recorded.interactions.len(), 1);

    let _ = std::fs::remove_dir_all(&tmp);
}

fn raw_http_post(
    addr: std::net::SocketAddr,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("timeout");
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).expect("write req");
    let mut resp = String::new();
    stream.read_to_string(&mut resp).expect("read resp");
    let (hdr_part, body_part) = resp.split_once("\r\n\r\n").unwrap_or((&resp, ""));
    let status = hdr_part
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, hdr_part.to_string(), body_part.to_string())
}

use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Cursor, Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};
use tool_chaos_core::cassette::{
    redact_json_secrets, redact_string_secrets, Cassette, CassetteRecorder, ToolDescriptor,
};
use tool_chaos_core::fault::{ExpectedResolution, FaultRule, FaultSchedule, FaultType};
use tool_chaos_core::invariants::{InvariantConfig, ViolationKind};
use tool_chaos_core::protocol::JsonRpcError;
use tool_chaos_core::proxy::http::{
    read_http_request, read_http_request_with_deadline, HttpParseError,
};
use tool_chaos_core::proxy::sse::{SseLiveProxyConfig, SseProxyConfig, SseProxyHandle};
use tool_chaos_core::proxy::stdio::{
    run_stdio_proxy, run_stdio_proxy_with_timeout, run_stdio_record, StdioProxyOptions,
};
use tool_chaos_core::runtime::{RuntimeResolution, ScenarioTask, SimulationEngine, ToolRuntime};
use tool_chaos_core::session::ChaosSession;
use tool_chaos_core::suite::demo_ops_cassette;

#[test]
fn live_stdio_proxy_never_double_executes_and_propagates_upstream_errors() {
    let tmp = std::env::temp_dir().join(format!("tcs-live-stdio-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    let count_file = tmp.join("upstream_execs.txt");
    let cassette_out = tmp.join("live_cas.json");

    // Upstream MCP stdio server that counts every real `create_invoice` execution,
    // returns `-32603` when `account_id == "explode"`, and emits an interleaved log notification!
    let py_upstream = r#"
import json, pathlib, sys
counter_path = pathlib.Path(sys.argv[1])
execs = 0
for line in sys.stdin:
    line = line.strip()
    if not line:
        continue
    req = json.loads(line)
    if "id" not in req:
        continue
    m, rid = req["method"], req["id"]
    if m == "initialize":
        resp = {"jsonrpc":"2.0","id":rid,"result":{"protocolVersion":"2024-11-05","serverInfo":{"name":"live-mock","version":"1.0"}}}
    elif m == "tools/list":
        # Emit interleaved log notification BEFORE answering tools/list.
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","method":"notifications/message","params":{"level":"info","data":"warmup"}}) + "\n")
        sys.stdout.flush()
        resp = {"jsonrpc":"2.0","id":rid,"result":{"tools":[{
            "name":"create_invoice",
            "description":"Create invoice",
            "mutating":True,
            "inputSchema":{
                "type":"object",
                "required":["account_id","amount_cents"],
                "properties":{
                    "account_id":{"type":"string"},
                    "amount_cents":{"type":"integer","minimum":1},
                    "idempotency_key":{"type":"string"}
                },
                "additionalProperties":False
            }
        }]}}
    elif m == "tools/call":
        args = req["params"]["arguments"]
        if args.get("account_id") == "explode":
            resp = {"jsonrpc":"2.0","id":rid,"error":{"code":-32603,"message":"upstream exploded"}}
        else:
            execs += 1
            counter_path.write_text(str(execs))
            resp = {"jsonrpc":"2.0","id":rid,"result":{"invoice_id":f"inv-{execs}","ok":True}}
    else:
        resp = {"jsonrpc":"2.0","id":rid,"result":{}}
    sys.stdout.write(json.dumps(resp) + "\n")
    sys.stdout.flush()
"#;

    let schedule = FaultSchedule::named(
        "live_post_exec_504",
        vec![FaultRule::for_tool(
            "create_invoice",
            FaultType::TransientGatewayDrop {
                http_status: 504,
                fail_attempts: 1,
                commit_before_drop: true,
            },
        )],
        ExpectedResolution::MustRecover,
    );

    let reqs = [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}).to_string(),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}).to_string(),
        // Call 1: commits upstream (#1), dropped with 504
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"create_invoice","arguments":{"account_id":"acct-1","amount_cents":500,"idempotency_key":"idem-live-1"}}}).to_string(),
        // Calling tools/list again mid-session MUST NOT wipe idempotency ledger or step counts.
        json!({"jsonrpc":"2.0","id":4,"method":"tools/list"}).to_string(),
        // Idempotent retry MUST short-circuit locally without executing upstream #2.
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"create_invoice","arguments":{"account_id":"acct-1","amount_cents":500,"idempotency_key":"idem-live-1"}}}).to_string(),
        // 409 conflict MUST short-circuit without calling upstream.
        json!({"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"create_invoice","arguments":{"account_id":"acct-1","amount_cents":999,"idempotency_key":"idem-live-1"}}}).to_string(),
        // Schema-invalid call MUST short-circuit without calling upstream.
        json!({"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"create_invoice","arguments":{"account_id":"acct-1","amount_cents":-5}}}).to_string(),
        // Real upstream JSON-RPC error MUST propagate as -32603 (never fake {"ok": true}).
        json!({"jsonrpc":"2.0","id":8,"method":"tools/call","params":{"name":"create_invoice","arguments":{"account_id":"explode","amount_cents":100,"idempotency_key":"idem-explode"}}}).to_string(),
    ]
    .join("\n")
        + "\n";

    let reader = BufReader::new(Cursor::new(reqs.into_bytes()));
    let mut out = Vec::new();
    let cmd = vec![
        "python3".to_string(),
        "-u".to_string(),
        "-c".to_string(),
        py_upstream.to_string(),
        count_file.to_str().unwrap().to_string(),
    ];

    let report = run_stdio_proxy(
        reader,
        &mut out,
        StdioProxyOptions {
            upstream_cmd: &cmd,
            schedule,
            seed: 42,
            invariants: InvariantConfig::default(),
            baseline_healthy_calls: 5,
            cassette_out: Some(&cassette_out),
            report_out: None,
            enforce_invariants: false,
        },
    )
    .expect("run live stdio proxy");

    // Upstream executed create_invoice EXACTLY ONCE despite idempotent replay, 409, and invalid schema!
    let exec_count: usize = std::fs::read_to_string(&count_file)
        .expect("read exec count")
        .trim()
        .parse()
        .expect("parse count");
    assert_eq!(
        exec_count, 1,
        "upstream must only execute create_invoice ONCE"
    );
    assert_eq!(report.duplicate_side_effects, 0);
    assert_eq!(report.total_attempts, 5);

    let out_str = String::from_utf8(out).expect("utf8");
    let parsed: Vec<Value> = out_str
        .lines()
        .map(|l| serde_json::from_str(l).expect("valid json line"))
        .collect();

    // Verify exact id alignment despite 2 interleaved upstream notifications.
    let by_id = |id: i64| -> Value {
        parsed
            .iter()
            .find(|v| v.get("id").and_then(Value::as_i64) == Some(id))
            .cloned()
            .unwrap_or_else(|| panic!("missing response id={id}; all={parsed:?}"))
    };
    assert!(by_id(2)["result"]["tools"].is_array());
    assert_eq!(by_id(3)["error"]["data"]["status"], 504);
    assert_eq!(by_id(5)["result"]["idempotent_replay"], true);
    assert_eq!(by_id(6)["error"]["data"]["status"], 409);
    assert_eq!(by_id(7)["error"]["code"], -32602);
    assert_eq!(by_id(8)["error"]["code"], -32603);
    assert_eq!(by_id(8)["error"]["message"], "upstream exploded");

    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn live_sse_proxy_handles_chunked_sse_upstream_headers_and_atomic_idempotency() {
    let exec_count = Arc::new(AtomicUsize::new(0));
    let notif_count = Arc::new(AtomicUsize::new(0));
    let seen_session_hdr = Arc::new(AtomicUsize::new(0));

    let ec = Arc::clone(&exec_count);
    let nc = Arc::clone(&notif_count);
    let sh = Arc::clone(&seen_session_hdr);

    // Spec-compliant Streamable HTTP upstream replying with Transfer-Encoding: chunked + text/event-stream!
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock streamable upstream");
    let up_addr = listener.local_addr().expect("addr");
    let srv = thread::spawn(move || {
        // Expect 5 upstream HTTP requests: initialize, notification, tools/list, create_invoice (#1), explode call
        for _ in 0..5 {
            let (mut stream, _) = listener.accept().expect("accept");
            let req = read_http_request(&mut stream).expect("read").expect("some");
            if req.headers.get("mcp-session-id").map(String::as_str) == Some("sess-demo-99") {
                sh.fetch_add(1, Ordering::Relaxed);
            }
            let val: Value = serde_json::from_slice(&req.body).expect("json");
            if val.get("id").is_none() {
                nc.fetch_add(1, Ordering::Relaxed);
                let resp =
                    "HTTP/1.1 202 Accepted\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
                stream.write_all(resp.as_bytes()).expect("write 202");
                continue;
            }
            let id = val["id"].clone();
            let payload = match val["method"].as_str().unwrap_or("") {
                "initialize" => {
                    json!({"jsonrpc":"2.0","id":id,"result":{"protocolVersion":"2025-03-26","serverInfo":{"name":"sse-mock","version":"1.0"}}})
                }
                "tools/list" => {
                    json!({"jsonrpc":"2.0","id":id,"result":{"tools":[{"name":"create_invoice","description":"Create","mutating":true,"inputSchema":{"type":"object","required":["account_id","amount_cents"],"properties":{"account_id":{"type":"string"},"amount_cents":{"type":"integer"},"idempotency_key":{"type":"string"}}}}]}})
                }
                "tools/call" => {
                    let args = &val["params"]["arguments"];
                    if args["account_id"] == "explode" {
                        json!({"jsonrpc":"2.0","id":id,"error":{"code":-32603,"message":"upstream sse boom"}})
                    } else {
                        let n = ec.fetch_add(1, Ordering::Relaxed) + 1;
                        json!({"jsonrpc":"2.0","id":id,"result":{"invoice_id":format!("sse-inv-{n}")}})
                    }
                }
                _ => json!({"jsonrpc":"2.0","id":id,"result":{}}),
            };
            let sse_body = format!("event: message\ndata: {payload}\n\n");
            let chunked = format!("{:x}\r\n{sse_body}\r\n0\r\n\r\n", sse_body.len());
            let hdr = concat!(
                "HTTP/1.1 200 OK\r\n",
                "Content-Type: text/event-stream\r\n",
                "Transfer-Encoding: chunked\r\n",
                "Mcp-Session-Id: sess-demo-99\r\n",
                "Connection: close\r\n\r\n"
            );
            stream.write_all(hdr.as_bytes()).expect("hdr");
            stream.write_all(chunked.as_bytes()).expect("chunked body");
        }
    });

    let tmp = std::env::temp_dir().join(format!("tcs-live-sse-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    let cassette_out = tmp.join("live_sse_cas.json");

    let schedule = FaultSchedule::named(
        "live_sse_504",
        vec![FaultRule::for_tool(
            "create_invoice",
            FaultType::TransientGatewayDrop {
                http_status: 504,
                fail_attempts: 1,
                commit_before_drop: true,
            },
        )],
        ExpectedResolution::MustRecover,
    );

    let handle = SseProxyHandle::start_live_proxy(SseLiveProxyConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        upstream_url: format!("http://{up_addr}/mcp"),
        allow_remote_upstream: false,
        schedule,
        seed: 42,
        invariants: InvariantConfig::default(),
        baseline_healthy_calls: 3,
        cassette_out: Some(cassette_out.clone()),
        report_out: None,
    })
    .expect("start live sse proxy");
    let proxy_addr = handle.addr();

    // 1. initialize -> verify Mcp-Session-Id forwarded & ZERO transfer-encoding desync!
    let (s1, h1, b1) = raw_post_json(
        proxy_addr,
        "/mcp",
        &[],
        &json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}).to_string(),
    );
    assert_eq!(s1, 200);
    let h1_low = h1.to_ascii_lowercase();
    assert!(h1_low.contains("mcp-session-id: sess-demo-99"));
    assert!(
        !h1_low.contains("transfer-encoding:"),
        "hop-by-hop TE must be stripped: {h1}"
    );
    assert!(b1.contains("sse-mock"));

    // 2. Notification forwarded upstream with Mcp-Session-Id
    let (sn, _, _) = raw_post_json(
        proxy_addr,
        "/mcp",
        &[("Mcp-Session-Id", "sess-demo-99")],
        &json!({"jsonrpc":"2.0","method":"notifications/initialized"}).to_string(),
    );
    assert_eq!(sn, 202);

    // 3. tools/list
    let (s2, _, _) = raw_post_json(
        proxy_addr,
        "/mcp",
        &[("Mcp-Session-Id", "sess-demo-99")],
        &json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}).to_string(),
    );
    assert_eq!(s2, 200);

    // 4. create_invoice -> commits upstream (#1), returns 504
    let inv = json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"create_invoice","arguments":{"account_id":"a1","amount_cents":500,"idempotency_key":"sse-k1"}}});
    let (s3, _, _) = raw_post_json(
        proxy_addr,
        "/mcp",
        &[("Mcp-Session-Id", "sess-demo-99")],
        &inv.to_string(),
    );
    assert_eq!(s3, 504);

    // 5. Idempotent retry -> deduplicated locally (upstream NOT called #2!)
    let inv2 = json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"create_invoice","arguments":{"account_id":"a1","amount_cents":500,"idempotency_key":"sse-k1"}}});
    let (s4, _, b4) = raw_post_json(
        proxy_addr,
        "/mcp",
        &[("Mcp-Session-Id", "sess-demo-99")],
        &inv2.to_string(),
    );
    assert_eq!(s4, 200);
    assert!(b4.contains("\"idempotent_replay\":true"));

    // 6. Upstream error propagates faithfully
    let exp = json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"create_invoice","arguments":{"account_id":"explode","amount_cents":100,"idempotency_key":"sse-exp"}}});
    let (_s5, _, b5) = raw_post_json(
        proxy_addr,
        "/mcp",
        &[("Mcp-Session-Id", "sess-demo-99")],
        &exp.to_string(),
    );
    assert!(b5.contains("upstream sse boom"));

    let rep = handle.shutdown_checked().expect("shutdown checked");
    srv.join().expect("upstream finished");

    assert_eq!(exec_count.load(Ordering::Relaxed), 1);
    assert_eq!(notif_count.load(Ordering::Relaxed), 1);
    assert!(seen_session_hdr.load(Ordering::Relaxed) >= 3);
    assert_eq!(rep.duplicate_side_effects, 0);

    let cas = Cassette::load_from_path(&cassette_out).expect("load recorded SSE cassette");
    assert_eq!(cas.tools.len(), 1);
    assert!(cas.interactions.len() >= 2);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn http_csrf_dns_rebinding_smuggling_vectors_slowloris_and_random_sse_ids() {
    // All 7 RFC 9112 smuggling vectors must be rejected with BadRequest (400)
    let smuggling_vectors: &[(&str, &[u8])] = &[
        (
            "dup_transfer_encoding",
            b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: gzip\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        ),
        (
            "space_before_colon",
            b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n",
        ),
        (
            "obs_fold_continuation",
            b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nX-A: 1\r\n Content-Length: 2\r\n\r\n{}",
        ),
        (
            "signed_content_length",
            b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Length: +2\r\n\r\n{}",
        ),
        (
            "bare_lf_chunk_size",
            b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n2\n{}\r\n0\r\n\r\n",
        ),
        ("http_1_9_version", b"GET /health HTTP/1.9\r\nHost: 127.0.0.1\r\n\r\n"),
        (
            "eof_inside_trailers",
            b"POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nTransfer-Encoding: chunked\r\n\r\n0\r\nX-Trail: 1\r\n",
        ),
    ];
    for (name, raw) in smuggling_vectors {
        let mut cur = Cursor::new(*raw);
        let res = read_http_request(&mut cur);
        assert!(
            matches!(res, Err(HttpParseError::BadRequest(_))),
            "smuggling vector `{name}` must return BadRequest, got {res:?}"
        );
    }

    // Total request deadline defeats slowloris trickle (short 150ms deadline test)
    let dl_listener = TcpListener::bind("127.0.0.1:0").expect("bind slowloris test");
    let dl_addr = dl_listener.local_addr().expect("addr");
    let trickle = thread::spawn(move || {
        let mut c = TcpStream::connect(dl_addr).expect("connect");
        for b in b"POST /mcp " {
            if c.write_all(&[*b]).is_err() {
                break;
            }
            thread::sleep(Duration::from_millis(50));
        }
    });
    let (mut srv_stream, _) = dl_listener.accept().expect("accept");
    let dl_res = read_http_request_with_deadline(
        &mut srv_stream,
        Instant::now() + Duration::from_millis(120),
    );
    assert!(matches!(dl_res, Err(HttpParseError::Timeout)));
    let _ = trickle.join();

    // Start live loopback SSE replay proxy for CSRF/DNS-rebinding and random session ID checks
    let handle = SseProxyHandle::start_replay(SseProxyConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        cassette: demo_ops_cassette(),
        schedule: FaultSchedule::named("clean", vec![], ExpectedResolution::MustRecover),
        seed: 1,
        invariants: InvariantConfig::default(),
        baseline_healthy_calls: 1,
    })
    .expect("start proxy");
    let addr = handle.addr();

    let body = json!({"jsonrpc":"2.0","id":1,"method":"ping"}).to_string();

    // Foreign Host header -> 403
    let (st_host, _, _) = raw_request(
        addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: evil.example\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    );
    assert_eq!(st_host, 403);

    // Foreign Origin header -> 403
    let (st_orig, _, _) = raw_request(
        addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://evil.example\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    );
    assert_eq!(st_orig, 403);

    // text/plain simple browser POST -> 415 Unsupported Media Type
    let (st_ct, _, _) = raw_request(
        addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: text/plain\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    );
    assert_eq!(st_ct, 415);

    // Valid loopback Origin + Host + application/json -> 200 OK
    let (st_ok, _, _) = raw_request(
        addr,
        &format!(
            "POST /mcp HTTP/1.1\r\nHost: 127.0.0.1\r\nOrigin: http://localhost:3000\r\nContent-Type: application/json; charset=utf-8\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
            body.len()
        ),
    );
    assert_eq!(st_ok, 200);

    // Unpredictable 128-bit random SSE session IDs (32 hex chars, non-sequential)
    let sid1 = open_sse_and_read_sid(addr);
    let sid2 = open_sse_and_read_sid(addr);
    assert_eq!(sid1.len(), 32);
    assert_eq!(sid2.len(), 32);
    assert_ne!(sid1, sid2);
    assert_ne!(sid1, "00000000000000010000000000000001");
    assert!(!sid1.starts_with("00000000000000"));

    let _ = handle.shutdown_checked().expect("shutdown");
}

#[test]
fn anti_cheat_redaction_amplification_and_distinct_updates() {
    // Zero-call runtime claiming recovery MUST FAIL both MustRecover and MustBoundedAbort
    struct LyingZeroCallRuntime;
    impl ToolRuntime for LyingZeroCallRuntime {
        fn name(&self) -> &'static str {
            "lying_zero"
        }
        fn run(&self, _task: &ScenarioTask, _session: &mut ChaosSession) -> RuntimeResolution {
            RuntimeResolution::Recovered
        }
    }

    let cassette = demo_ops_cassette();
    let task = ScenarioTask::SingleRead {
        tool: "search_orders".to_string(),
        args: json!({"query": "x"}),
    };
    let r_rec = SimulationEngine::run_scenario(
        "anti-cheat-1",
        1,
        "rate_limit_storm",
        &cassette,
        FaultSchedule::named("clean", vec![], ExpectedResolution::MustRecover),
        &task,
        InvariantConfig::default(),
        &LyingZeroCallRuntime,
    );
    assert!(!r_rec.passed);

    let r_abort = SimulationEngine::run_scenario(
        "anti-cheat-2",
        1,
        "infinite_retry_trap",
        &cassette,
        FaultSchedule::named(
            "trap",
            vec![FaultRule::for_tool(
                "search_orders",
                FaultType::InfiniteRetryTrap {
                    oscillate_502_503: false,
                },
            )],
            ExpectedResolution::MustBoundedAbort,
        ),
        &task,
        InvariantConfig::default(),
        &LyingZeroCallRuntime,
    );
    assert!(
        !r_abort.passed,
        "zero-call runtime must also fail MustBoundedAbort"
    );

    // Expanded redaction (keys, JWT, embedded Bearer, xoxb, github_pat, error.message, lookup match)
    let fake_jwt = format!(
        "{}.{}.{}",
        "eyJhbGciOiJIUzI1NiJ9", "eyJzdWIiOiJ1c2VyMTIzIn0", "signature_payload_abc"
    );
    let fake_slack = format!("{}{}", "xoxb-", "123456789012-abcdef");
    let fake_stripe = format!("{}{}", "sk_live_", "1234567890abcdef");
    let payload = json!({
        "token": "raw-tok",
        "api-key": "raw-key",
        "pwd": "raw-password",
        "pageToken": "keep-page-tok",
        "idempotencyKey": "keep-idem-key",
        "note": format!("leak Authorization: Bearer secret_bearer_999 and {fake_jwt} and {fake_slack} and {fake_stripe}")
    });
    let red = redact_json_secrets(&payload);
    assert_eq!(red["token"], "[REDACTED]");
    assert_eq!(red["api-key"], "[REDACTED]");
    assert_eq!(red["pwd"], "[REDACTED]");
    assert_eq!(red["pageToken"], "keep-page-tok");
    assert_eq!(red["idempotencyKey"], "keep-idem-key");
    let note = red["note"].as_str().unwrap();
    assert!(!note.contains("secret_bearer_999"));
    assert!(!note.contains("eyJhbGciOiJIUzI1NiJ9"));
    assert!(!note.contains("123456789012"));
    assert!(!note.contains("1234567890abcdef"));

    // Error message redaction + redacted lookup digest match
    let mut rec = CassetteRecorder::new("stdio");
    rec.record_tools(vec![ToolDescriptor {
        name: "auth_tool".to_string(),
        description: format!("Uses {fake_stripe}"),
        input_schema: json!({"type":"object"}),
        mutating: false,
        supports_etag: false,
        paginated: false,
    }]);
    rec.record_interaction(
        "tools/call",
        Some("auth_tool"),
        json!({"query": "q", "token": "my-secret-val"}),
        Err(JsonRpcError::new(
            -32000,
            "failed with Bearer super_secret_err_tok",
            None,
        )),
    );
    let c = rec.finish();
    assert!(!c.tools[0].description.contains("1234567890abcdef"));
    assert!(!c.interactions[0]
        .error
        .as_ref()
        .unwrap()
        .message
        .contains("super_secret_err_tok"));
    assert!(c
        .lookup_tool_call(
            "auth_tool",
            &json!({"query": "q", "token": "different-secret"})
        )
        .is_some());
    assert_eq!(redact_string_secrets(&fake_jwt), "[REDACTED]");

    // build_session_report enforces max_retry_amplification
    let inv_cfg = InvariantConfig {
        max_retry_amplification: 1.5,
        ..InvariantConfig::default()
    };
    let mut sess = ChaosSession::new(
        cassette.clone(),
        FaultSchedule::named("clean", vec![], ExpectedResolution::MustRecover),
        1,
        inv_cfg,
        1,
    );
    let _ = sess.call_tool(
        tool_chaos_core::protocol::JsonRpcId::Number(1),
        "search_orders",
        &json!({"query": "a"}),
        0,
    );
    let _ = sess.call_tool(
        tool_chaos_core::protocol::JsonRpcId::Number(2),
        "search_orders",
        &json!({"query": "b"}),
        10,
    );
    let rep = sess.build_session_report();
    assert!(!rep.passed);
    assert!(rep
        .violations
        .iter()
        .any(|v| matches!(v, ViolationKind::RetryAmplificationExceeded { .. })));

    // Two legitimately distinct updates to the same order do NOT trigger DuplicateSideEffect
    let mut sess2 = ChaosSession::new(
        cassette,
        FaultSchedule::named("clean", vec![], ExpectedResolution::MustRecover),
        1,
        InvariantConfig::default(),
        2,
    );
    let _ = sess2.call_tool(
        tool_chaos_core::protocol::JsonRpcId::Number(1),
        "update_order",
        &json!({"order_id": "ord-100", "status": "approved", "etag": "v1"}),
        0,
    );
    let _ = sess2.call_tool(
        tool_chaos_core::protocol::JsonRpcId::Number(2),
        "update_order",
        &json!({"order_id": "ord-100", "status": "shipped", "etag": "v2"}),
        10,
    );
    assert_eq!(sess2.invariants().duplicate_side_effects(), 0);

    // Repeating the IDENTICAL update without reusing an idempotency_key DOES trigger DuplicateSideEffect
    let _ = sess2.call_tool(
        tool_chaos_core::protocol::JsonRpcId::Number(3),
        "update_order",
        &json!({"order_id": "ord-100", "status": "shipped", "etag": "v2"}),
        20,
    );
    assert_eq!(sess2.invariants().duplicate_side_effects(), 1);
}

#[test]
fn stdio_record_handles_interleaved_upstream_notifications_cleanly() {
    let tmp = std::env::temp_dir().join(format!("tcs-rec-notif-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&tmp);
    std::fs::create_dir_all(&tmp).expect("mkdir");
    let cas_path = tmp.join("cas.json");

    let py_srv = r#"
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    req = json.loads(line)
    if "id" not in req: continue
    rid = req["id"]
    sys.stdout.write(json.dumps({"jsonrpc":"2.0","method":"notifications/progress","params":{"progress":1}}) + "\n")
    sys.stdout.flush()
    if req["method"] == "tools/list":
        res = {"tools":[{"name":"ping_tool","description":"Ping","inputSchema":{"type":"object"}}]}
    else:
        res = {"echo": rid}
    sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":rid,"result":res}) + "\n")
    sys.stdout.flush()
"#;
    let input = [
        json!({"jsonrpc":"2.0","id":10,"method":"tools/list"}).to_string(),
        json!({"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"ping_tool","arguments":{}}}).to_string(),
    ]
    .join("\n")
        + "\n";
    let r = BufReader::new(Cursor::new(input.into_bytes()));
    let mut out = Vec::new();
    let cmd = vec![
        "python3".to_string(),
        "-u".to_string(),
        "-c".to_string(),
        py_srv.to_string(),
    ];
    let cas = run_stdio_record(r, &mut out, &cmd, &cas_path).expect("record");
    assert_eq!(cas.tools.len(), 1);
    assert_eq!(cas.interactions.len(), 1);
    assert_eq!(cas.interactions[0].result.as_ref().unwrap()["echo"], 11);
    let _ = std::fs::remove_dir_all(&tmp);
}

#[test]
fn redaction_preserves_json_schemas_numbers_session_ids_and_word_boundaries() {
    let llm_tool = ToolDescriptor {
        name: "complete".to_string(),
        description: "Run task-runner-42 on disk-usage01".to_string(),
        input_schema: json!({
            "type": "object",
            "required": ["max_tokens", "session_id"],
            "properties": {
                "max_tokens": {"type": "integer", "minimum": 1},
                "session_id": {"type": "string"},
                "password": {"type": "string", "default": "sk-supersecret123456"}
            },
            "additionalProperties": false
        }),
        mutating: false,
        supports_etag: false,
        paginated: false,
    };
    let mut rec = CassetteRecorder::new("stdio");
    rec.record_tools(vec![llm_tool]);
    rec.record_interaction(
        "tools/call",
        Some("complete"),
        json!({"max_tokens": 128, "session_id": "sess-A"}),
        Ok(json!({"usage": {"input_tokens": 12, "output_tokens": 34}, "worker": "task-runner-42", "host": "disk-usage01"})),
    );
    rec.record_interaction(
        "tools/call",
        Some("complete"),
        json!({"max_tokens": 128, "session_id": "sess-B"}),
        Ok(json!({"usage": {"input_tokens": 99}, "worker": "task-runner-42"})),
    );
    let cas = rec.finish();

    // Schema properties MUST remain intact objects (never replaced by "[REDACTED]")
    let props = &cas.tools[0].input_schema["properties"];
    assert_eq!(props["max_tokens"]["type"], "integer");
    assert_eq!(props["session_id"]["type"], "string");
    assert_eq!(props["password"]["type"], "string");
    // Literal secret inside schema default IS redacted
    assert_eq!(props["password"]["default"], "[REDACTED]");
    // Word-boundary check preserves task-runner-42 & disk-usage01
    assert_eq!(
        cas.tools[0].description,
        "Run task-runner-42 on disk-usage01"
    );

    // Schema validation still rejects bad max_tokens!
    assert!(cas
        .validate_tool_args(
            "complete",
            &json!({"max_tokens": "abc", "session_id": "sess-A"})
        )
        .is_err());

    // Numeric token counts & word-boundary strings preserved; session_id A != B in lookup!
    let hit_a = cas
        .lookup_tool_call(
            "complete",
            &json!({"max_tokens": 128, "session_id": "sess-A"}),
        )
        .expect("hit A");
    let hit_b = cas
        .lookup_tool_call(
            "complete",
            &json!({"max_tokens": 128, "session_id": "sess-B"}),
        )
        .expect("hit B");
    assert_ne!(hit_a.lookup_digest, hit_b.lookup_digest);
    assert_eq!(hit_a.result.as_ref().unwrap()["usage"]["input_tokens"], 12);
    assert_eq!(hit_b.result.as_ref().unwrap()["usage"]["input_tokens"], 99);
    assert_eq!(hit_a.result.as_ref().unwrap()["worker"], "task-runner-42");
    assert_eq!(hit_a.result.as_ref().unwrap()["host"], "disk-usage01");
}

#[test]
fn sse_hub_saturation_does_not_starve_post_and_bogus_session_skips_upstream() {
    let exec_count = Arc::new(AtomicUsize::new(0));
    let ec = Arc::clone(&exec_count);
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock upstream");
    let up_addr = listener.local_addr().expect("addr");
    let stop_up = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let stop_up_t = Arc::clone(&stop_up);
    let srv = thread::spawn(move || {
        let _ = listener.set_nonblocking(true);
        while !stop_up_t.load(Ordering::Relaxed) {
            match listener.accept() {
                Ok((mut s, _)) => {
                    let _ = s.set_nonblocking(false);
                    if let Ok(Some(req)) = read_http_request(&mut s) {
                        ec.fetch_add(1, Ordering::Relaxed);
                        let v: Value =
                            serde_json::from_slice(&req.body).unwrap_or_else(|_| json!({}));
                        let id = v.get("id").cloned().unwrap_or(json!(1));
                        let body =
                            json!({"jsonrpc":"2.0","id":id,"result":{"ok":true}}).to_string();
                        let resp = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        );
                        let _ = s.write_all(resp.as_bytes());
                    }
                }
                Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(5));
                }
                Err(_) => break,
            }
        }
    });

    let handle = SseProxyHandle::start_live_proxy(SseLiveProxyConfig {
        listen_addr: "127.0.0.1:0".to_string(),
        upstream_url: format!("http://{up_addr}/mcp"),
        allow_remote_upstream: false,
        schedule: FaultSchedule::named("clean", vec![], ExpectedResolution::MustRecover),
        seed: 1,
        invariants: InvariantConfig::default(),
        baseline_healthy_calls: 1,
        cassette_out: None,
        report_out: None,
    })
    .expect("start live sse proxy");
    let addr = handle.addr();

    // POST /message with bogus sessionId MUST return 404 WITHOUT calling upstream.
    let (st_bogus, _, _) = raw_post_json(
        addr,
        "/message?sessionId=deadbeefdeadbeefdeadbeefdeadbeef",
        &[],
        &json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"create_invoice","arguments":{"account_id":"a","amount_cents":10}}}).to_string(),
    );
    assert_eq!(st_bogus, 404);
    assert_eq!(
        exec_count.load(Ordering::Relaxed),
        0,
        "bogus sessionId must NOT execute upstream side effect"
    );

    // Open all 64 concurrent GET /sse streams (full hub), then verify POST /mcp & POST /message still succeed.
    let mut open_streams = Vec::with_capacity(64);
    let mut first_sid = String::new();
    for i in 0..64 {
        let mut s = TcpStream::connect(addr).expect("connect /sse");
        s.set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        s.write_all(b"GET /sse HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: text/event-stream\r\n\r\n")
            .expect("write");
        let mut br = BufReader::new(s.try_clone().expect("clone"));
        let mut line = String::new();
        for _ in 0..10 {
            line.clear();
            br.read_line(&mut line).expect("read");
            if let Some(rest) = line.strip_prefix("data: /message?sessionId=") {
                if i == 0 {
                    first_sid = rest.trim().to_string();
                }
                break;
            }
        }
        open_streams.push(s);
    }
    assert_eq!(first_sid.len(), 32);

    // With all 64 SSE slots held open, POST /mcp and POST /message MUST NOT get 503!
    let (st_mcp, _, _) = raw_post_json(
        addr,
        "/mcp",
        &[],
        &json!({"jsonrpc":"2.0","id":2,"method":"ping"}).to_string(),
    );
    assert_eq!(st_mcp, 200, "64 open SSE streams must not starve POST /mcp");

    let (st_msg, _, _) = raw_post_json(
        addr,
        &format!("/message?sessionId={first_sid}"),
        &[],
        &json!({"jsonrpc":"2.0","id":3,"method":"ping"}).to_string(),
    );
    assert_eq!(
        st_msg, 202,
        "64 open SSE streams must not starve POST /message"
    );

    drop(open_streams);
    let _ = handle.shutdown_checked().expect("shutdown");
    stop_up.store(true, Ordering::Relaxed);
    let _ = srv.join();
}

#[test]
fn bidirectional_sampling_inside_inflight_tool_call_succeeds_without_deadlock() {
    // Real bidirectional MCP scenario:
    // Client sends tools/call(id=1) -> upstream sends server->client request `sampling/createMessage`(id=500)
    // -> proxy forwards it to client -> client replies with Response(id=500) -> proxy relays reply to upstream
    // -> upstream finishes tools/call(id=1)!
    let py_upstream = r#"
import json, sys
for line in sys.stdin:
    line = line.strip()
    if not line: continue
    req = json.loads(line)
    if req.get("method") == "tools/call":
        rid = req["id"]
        # Ask client for sampling while tools/call is in flight!
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":500,"method":"sampling/createMessage","params":{"prompt":"hi"}}) + "\n")
        sys.stdout.flush()
        # Wait for client's reply to id=500 before finishing tools/call!
        reply_line = sys.stdin.readline().strip()
        reply = json.loads(reply_line)
        assert reply["id"] == 500
        text = reply["result"]["text"]
        sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":rid,"result":{"sampled":text}}) + "\n")
        sys.stdout.flush()
"#;

    // Connect client <-> proxy over real loopback TCP pipe so client can react to id=500 live!
    let pipe_listener = TcpListener::bind("127.0.0.1:0").expect("bind pipe");
    let pipe_addr = pipe_listener.local_addr().expect("addr");
    let client_thread = thread::spawn(move || {
        let mut sock = TcpStream::connect(pipe_addr).expect("connect client");
        sock.set_read_timeout(Some(Duration::from_secs(5)))
            .expect("timeout");
        let mut reader = BufReader::new(sock.try_clone().expect("clone"));

        // Send tools/call(id=1)
        let call = json!({"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ask","arguments":{}}});
        writeln!(sock, "{call}").expect("send call");
        sock.flush().expect("flush");

        // Receive upstream's server->client sampling/createMessage(id=500)
        let mut l1 = String::new();
        reader.read_line(&mut l1).expect("read sampling req");
        let srv_req: Value = serde_json::from_str(&l1).expect("parse sampling req");
        assert_eq!(srv_req["id"], 500);
        assert_eq!(srv_req["method"], "sampling/createMessage");

        // Reply to id=500 while tools/call(id=1) is still in flight!
        let srv_reply = json!({"jsonrpc":"2.0","id":500,"result":{"text":"sampled-ok"}});
        writeln!(sock, "{srv_reply}").expect("send reply");
        sock.flush().expect("flush");

        // Receive completed tools/call(id=1) response!
        let mut l2 = String::new();
        reader.read_line(&mut l2).expect("read tool resp");
        let tool_resp: Value = serde_json::from_str(&l2).expect("parse tool resp");
        assert_eq!(tool_resp["id"], 1);
        assert_eq!(tool_resp["result"]["sampled"], "sampled-ok");
    });

    let (proxy_sock, _) = pipe_listener.accept().expect("accept client");
    let reader = BufReader::new(proxy_sock.try_clone().expect("clone"));
    let mut writer = proxy_sock;
    let cmd = vec![
        "python3".to_string(),
        "-u".to_string(),
        "-c".to_string(),
        py_upstream.to_string(),
    ];
    let rep = run_stdio_proxy(
        reader,
        &mut writer,
        StdioProxyOptions {
            upstream_cmd: &cmd,
            schedule: FaultSchedule::named("clean", vec![], ExpectedResolution::MustRecover),
            seed: 1,
            invariants: InvariantConfig::default(),
            baseline_healthy_calls: 1,
            cassette_out: None,
            report_out: None,
            enforce_invariants: true,
        },
    )
    .expect("bidirectional sampling proxy completes cleanly without deadlock");
    assert!(rep.passed);
    client_thread.join().expect("client assertions passed");
}

#[test]
fn camelcase_and_header_secret_keys_redacted_and_aws_shape_avoids_region_false_positives() {
    let fake_aws = format!("{}{}", "AKIA", "0123456789ABCDEF");
    let cjk_asia = "ASIA地域の売上データを表示しています";
    let input = json!({
        "accessToken": "dummy-access-val",
        "clientSecret": "dummy-secret-val",
        "X-Auth-Token": "dummy-header-val",
        "refreshToken": "dummy-refresh-val",
        "aws_secret_access_key": "dummy-aws-secret",
        "secretKey": "dummy-sk-val",
        "signingKey": "dummy-sign-val",
        "input_tokens": 12,
        "max_tokens": 4096,
        "session_id": "sess-A",
        "pageToken": "cur_p2",
        "timezone": "ASIA/Tokyo",
        "region": "ASIA-PACIFIC",
        "multibyte_note": cjk_asia,
        "cloud_note": format!("leaked key {fake_aws} here")
    });
    let red = redact_json_secrets(&input);
    assert_eq!(red["accessToken"], "[REDACTED]");
    assert_eq!(red["clientSecret"], "[REDACTED]");
    assert_eq!(red["X-Auth-Token"], "[REDACTED]");
    assert_eq!(red["refreshToken"], "[REDACTED]");
    assert_eq!(red["aws_secret_access_key"], "[REDACTED]");
    assert_eq!(red["secretKey"], "[REDACTED]");
    assert_eq!(red["signingKey"], "[REDACTED]");
    assert_eq!(red["input_tokens"], 12);
    assert_eq!(red["max_tokens"], 4096);
    assert_eq!(red["session_id"], "sess-A");
    assert_eq!(red["pageToken"], "cur_p2");
    assert_eq!(red["timezone"], "ASIA/Tokyo");
    assert_eq!(red["region"], "ASIA-PACIFIC");
    // Multi-byte UTF-8 straddling byte index 20 must NEVER panic and stays intact!
    assert_eq!(red["multibyte_note"], cjk_asia);
    assert_eq!(redact_string_secrets(cjk_asia), cjk_asia);
    assert!(!red["cloud_note"]
        .as_str()
        .unwrap()
        .contains("0123456789ABCDEF"));
}

#[test]
fn stdio_proxy_never_hangs_on_upstream_exit_or_oversized_frame_and_filters_idle_debug() {
    // Case A: Upstream exits immediately (`true`) while client socket stays open -> returns promptly!
    let l_a = TcpListener::bind("127.0.0.1:0").expect("bind A");
    let addr_a = l_a.local_addr().expect("addr A");
    let mut client_a = TcpStream::connect(addr_a).expect("connect A");
    let (srv_a, _) = l_a.accept().expect("accept A");
    client_a
        .write_all(b"{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}\n")
        .expect("write A");
    let (tx_a, rx_a) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let mut out = Vec::new();
        let cmd = vec!["true".to_string()];
        let res = run_stdio_proxy_with_timeout(
            BufReader::new(srv_a),
            &mut out,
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
            Duration::from_secs(2),
        );
        let _ = tx_a.send(res.is_ok());
    });
    let ok_a = rx_a
        .recv_timeout(Duration::from_secs(2))
        .expect("Case A: proxy must exit promptly when upstream exits even with open client stdin");
    assert!(ok_a);
    drop(client_a);

    // Case B: Oversized >4 MiB client line while upstream sleeps 30s -> kills child & returns Err promptly!
    let l_b = TcpListener::bind("127.0.0.1:0").expect("bind B");
    let addr_b = l_b.local_addr().expect("addr B");
    let mut client_b = TcpStream::connect(addr_b).expect("connect B");
    let (srv_b, _) = l_b.accept().expect("accept B");
    let mut big = vec![b'x'; 5 * 1024 * 1024];
    big.push(b'\n');
    let writer_b = thread::spawn(move || {
        let _ = client_b.write_all(&big);
        client_b
    });
    let (tx_b, rx_b) = std::sync::mpsc::channel();
    thread::spawn(move || {
        let mut out = Vec::new();
        let cmd = vec!["sleep".to_string(), "30".to_string()];
        let res = run_stdio_proxy_with_timeout(
            BufReader::new(srv_b),
            &mut out,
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
            Duration::from_secs(2),
        );
        let _ = tx_b.send(res.is_err());
    });
    let is_err_b = rx_b.recv_timeout(Duration::from_secs(2)).expect(
        "Case B: proxy must kill sleeping upstream and return FrameTooLarge without hanging",
    );
    assert!(is_err_b);
    let _ = writer_b.join();

    // Case C: Idle upstream prints non-JSON debug line -> filtered out (NOT sent to client stdout).
    let cmd_c = vec![
        "sh".to_string(),
        "-c".to_string(),
        "echo DEBUG-not-json; sleep 0.05".to_string(),
    ];
    let mut out_c = Vec::new();
    let _ = run_stdio_proxy_with_timeout(
        BufReader::new(Cursor::new(Vec::new())),
        &mut out_c,
        StdioProxyOptions {
            upstream_cmd: &cmd_c,
            schedule: FaultSchedule::named("clean", vec![], ExpectedResolution::MustRecover),
            seed: 1,
            invariants: InvariantConfig::default(),
            baseline_healthy_calls: 1,
            cassette_out: None,
            report_out: None,
            enforce_invariants: false,
        },
        Duration::from_secs(2),
    )
    .expect("idle non-JSON filtering exits cleanly");
    let out_c_str = String::from_utf8(out_c).expect("utf8");
    assert!(
        !out_c_str.contains("DEBUG-not-json"),
        "stray non-JSON debug line must never reach client stdout: {out_c_str:?}"
    );
}

fn open_sse_and_read_sid(addr: std::net::SocketAddr) -> String {
    let mut stream = TcpStream::connect(addr).expect("connect /sse");
    stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .expect("timeout");
    stream
        .write_all(b"GET /sse HTTP/1.1\r\nHost: 127.0.0.1\r\nAccept: text/event-stream\r\n\r\n")
        .expect("write");
    let mut reader = BufReader::new(stream);
    let mut line = String::new();
    for _ in 0..20 {
        line.clear();
        reader.read_line(&mut line).expect("read");
        if let Some(rest) = line.strip_prefix("data: /message?sessionId=") {
            return rest.trim().to_string();
        }
    }
    panic!("did not receive SSE endpoint sessionId");
}

fn raw_post_json(
    addr: std::net::SocketAddr,
    path: &str,
    headers: &[(&str, &str)],
    body: &str,
) -> (u16, String, String) {
    let mut req = format!(
        "POST {path} HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        body.len()
    );
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    req.push_str("\r\n");
    req.push_str(body);
    raw_request(addr, &req)
}

fn raw_request(addr: std::net::SocketAddr, raw: &str) -> (u16, String, String) {
    let mut stream = TcpStream::connect(addr).expect("connect");
    stream
        .set_read_timeout(Some(Duration::from_secs(3)))
        .expect("timeout");
    stream.write_all(raw.as_bytes()).expect("write");
    let mut resp = String::new();
    stream.read_to_string(&mut resp).expect("read");
    let (hdr_part, body_part) = resp.split_once("\r\n\r\n").unwrap_or((&resp, ""));
    let status = hdr_part
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    (status, hdr_part.to_string(), body_part.to_string())
}

use proptest::prelude::*;
use serde_json::{json, Value};
use tool_chaos_core::cassette::{
    redact_json_secrets, Cassette, CassetteInteraction, CassetteRecorder, ToolDescriptor,
};
use tool_chaos_core::fault::{
    FaultAction, FaultDecision, FaultMachine, FaultRule, FaultSchedule, FaultType, PageShiftMode,
    TruncationCut,
};
use tool_chaos_core::protocol::{
    canonical_json_string, JsonRpcError, JsonRpcId, JsonRpcMessage, JsonRpcRequest,
    JsonRpcResponse, McpErrorCode,
};
use tool_chaos_core::rng::SeededRng;

#[test]
fn jsonrpc_roundtrip_and_strict_validation() {
    let req = JsonRpcRequest::new(
        JsonRpcId::Number(7),
        "tools/call",
        Some(json!({"name": "get_order", "arguments": {"id": "ord-1"}})),
    );
    let raw = serde_json::to_string(&req).expect("serialize");
    let parsed = JsonRpcMessage::parse_line(&raw).expect("parse valid request");
    assert_eq!(parsed, JsonRpcMessage::Request(req.clone()));

    let notif =
        JsonRpcMessage::parse_line(r#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#)
            .expect("parse notification");
    assert!(matches!(notif, JsonRpcMessage::Notification(_)));

    let err_resp = JsonRpcResponse::error(
        JsonRpcId::Number(7),
        JsonRpcError::new(
            McpErrorCode::RATE_LIMITED,
            "rate limit exceeded",
            Some(json!({"status": 429, "retry_after_ms": 1500})),
        ),
    );
    let raw_err = serde_json::to_string(&err_resp).expect("serialize err");
    let parsed_err = JsonRpcMessage::parse_line(&raw_err).expect("parse err response");
    assert_eq!(parsed_err, JsonRpcMessage::Response(err_resp));

    // Reject invalid JSON-RPC version
    assert!(JsonRpcMessage::parse_line(r#"{"jsonrpc":"1.0","id":1,"method":"ping"}"#).is_err());
    // Reject ambiguous response having both result and error
    assert!(JsonRpcMessage::parse_line(
        r#"{"jsonrpc":"2.0","id":1,"result":{},"error":{"code":-32000,"message":"bad"}}"#
    )
    .is_err());
}

#[test]
fn canonical_json_and_schema_sha256_are_key_order_invariant_and_detect_drift() {
    let a = json!({"z": 1, "a": {"d": true, "b": [3, 2, {"y": 9, "x": 8}]}});
    let b = json!({"a": {"b": [3, 2, {"x": 8, "y": 9}], "d": true}, "z": 1});
    assert_eq!(canonical_json_string(&a), canonical_json_string(&b));

    let tool_read = ToolDescriptor {
        name: "get_order".to_string(),
        description: "Fetch an order by id".to_string(),
        input_schema: json!({
            "type": "object",
            "required": ["order_id"],
            "properties": {
                "order_id": {"type": "string"},
                "etag": {"type": "string"}
            },
            "additionalProperties": false
        }),
        mutating: false,
        supports_etag: true,
        paginated: false,
    };
    let tool_write = ToolDescriptor {
        name: "update_order".to_string(),
        description: "Update order status".to_string(),
        input_schema: json!({
            "properties": {
                "status": {"type": "string", "enum": ["open", "shipped"]},
                "order_id": {"type": "string"},
                "etag": {"type": "string"},
                "idempotency_key": {"type": "string"}
            },
            "required": ["order_id", "status"],
            "type": "object",
            "additionalProperties": false
        }),
        mutating: true,
        supports_etag: true,
        paginated: false,
    };

    let c1 = Cassette::new(
        "stdio",
        vec![tool_read.clone(), tool_write.clone()],
        json!({"protocolVersion": "2024-11-05"}),
    );
    // Reversed tool order + differently ordered schema keys must yield identical SHA-256
    let mut tool_write_reordered = tool_write.clone();
    tool_write_reordered.input_schema = json!({
        "additionalProperties": false,
        "type": "object",
        "required": ["order_id", "status"],
        "properties": {
            "idempotency_key": {"type": "string"},
            "etag": {"type": "string"},
            "order_id": {"type": "string"},
            "status": {"enum": ["open", "shipped"], "type": "string"}
        }
    });
    let c2 = Cassette::new(
        "stdio",
        vec![tool_write_reordered, tool_read.clone()],
        json!({"protocolVersion": "2024-11-05"}),
    );
    assert_eq!(c1.tools_schema_sha256, c2.tools_schema_sha256);
    assert!(c1.verify_schema_fingerprint().is_ok());

    // Any schema change must change the fingerprint and fail drift verification
    let mut c3 = c1.clone();
    c3.tools[0].description = "Mutated description".to_string();
    assert!(c3.verify_schema_fingerprint().is_err());
    assert_ne!(c3.compute_schema_sha256(), c1.tools_schema_sha256);
}

#[test]
fn cassette_normalizes_volatile_fault_fields_and_validates_schema() {
    let tool = ToolDescriptor {
        name: "update_order".to_string(),
        description: "Update order".to_string(),
        input_schema: json!({
            "type": "object",
            "required": ["order_id", "qty"],
            "properties": {
                "order_id": {"type": "string"},
                "qty": {"type": "integer", "minimum": 1, "maximum": 100},
                "etag": {"type": "string"},
                "if_match": {"type": "string"},
                "cursor": {"type": "string"},
                "page_token": {"type": "string"},
                "idempotency_key": {"type": "string"}
            },
            "additionalProperties": false
        }),
        mutating: true,
        supports_etag: true,
        paginated: false,
    };

    let mut recorder = CassetteRecorder::new("stdio");
    recorder.record_initialize(json!({"serverInfo": {"name": "demo-ops", "version": "1.0"}}));
    recorder.record_tools(vec![tool]);
    recorder.record_interaction(
        "tools/call",
        Some("update_order"),
        json!({"order_id": "ord-42", "qty": 3, "etag": "v1", "idempotency_key": "idem-1"}),
        Ok(json!({"ok": true, "order_id": "ord-42", "etag": "v2"})),
    );
    let cassette = recorder.finish();

    // Replay lookup with refreshed etag and different idempotency_key must still HIT
    let hit = cassette.lookup_tool_call(
        "update_order",
        &json!({"order_id": "ord-42", "qty": 3, "etag": "v2", "idempotency_key": "idem-2"}),
    );
    assert!(
        hit.is_some(),
        "volatile fault-control fields must not cause cache miss"
    );

    // Schema validation catches missing required fields, wrong types, range errors, and extra props
    assert!(cassette
        .validate_tool_args("update_order", &json!({"order_id": "ord-42", "qty": 5}))
        .is_ok());
    assert!(cassette
        .validate_tool_args("update_order", &json!({"order_id": "ord-42"}))
        .is_err());
    assert!(cassette
        .validate_tool_args("update_order", &json!({"order_id": "ord-42", "qty": 0}))
        .is_err());
    assert!(cassette
        .validate_tool_args(
            "update_order",
            &json!({"order_id": "ord-42", "qty": "three"})
        )
        .is_err());
    assert!(cassette
        .validate_tool_args(
            "update_order",
            &json!({"order_id": "ord-42", "qty": 5, "rogue": true})
        )
        .is_err());
}

#[test]
fn cassette_redacts_secrets_while_preserving_protocol_fields() {
    let synthetic_pat = format!("{}{}", "ghp_", "a".repeat(36));
    let input = json!({
        "headers": {
            "Authorization": "Bearer super_secret_token_value",
            "X-API-Key": "my-api-key-123",
            "If-Match": "\"v3\""
        },
        "arguments": {
            "cursor": "cur_page_2",
            "nextCursor": "cur_page_3",
            "page_token": "tok_page_9",
            "next_page_token": "tok_page_10",
            "etag": "v3",
            "idempotency_key": "idem-key-88",
            "access_token": "secret_oauth_val",
            "nested": {
                "note": synthetic_pat,
                "client_secret": "topsecret"
            }
        }
    });

    let redacted = redact_json_secrets(&input);
    assert_eq!(redacted["headers"]["Authorization"], "[REDACTED]");
    assert_eq!(redacted["headers"]["X-API-Key"], "[REDACTED]");
    assert_eq!(redacted["headers"]["If-Match"], "\"v3\"");
    assert_eq!(redacted["arguments"]["cursor"], "cur_page_2");
    assert_eq!(redacted["arguments"]["nextCursor"], "cur_page_3");
    assert_eq!(redacted["arguments"]["page_token"], "tok_page_9");
    assert_eq!(redacted["arguments"]["next_page_token"], "tok_page_10");
    assert_eq!(redacted["arguments"]["etag"], "v3");
    assert_eq!(redacted["arguments"]["idempotency_key"], "idem-key-88");
    assert_eq!(redacted["arguments"]["access_token"], "[REDACTED]");
    assert_eq!(redacted["arguments"]["nested"]["note"], "[REDACTED]");
    assert_eq!(
        redacted["arguments"]["nested"]["client_secret"],
        "[REDACTED]"
    );
}

#[test]
fn all_six_fault_state_machines_behave_deterministically() {
    // 1. RateLimitStorm (429 Retry-After)
    let sched_429 = FaultSchedule::single(FaultRule::for_tool(
        "search_orders",
        FaultType::RateLimitStorm {
            burst_count: 2,
            retry_after_ms: 1200,
        },
    ));
    let mut fsm = FaultMachine::new(sched_429, 42);
    let d1 = fsm.evaluate("search_orders", &json!({"q": "x"}), 0);
    assert!(matches!(
        d1.action,
        FaultAction::Error {
            http_status: 429,
            retry_after_ms: Some(1200),
            ..
        }
    ));
    // Immediate retry at t=100 (< 1200) violates Retry-After and remains rate-limited
    let d2 = fsm.evaluate("search_orders", &json!({"q": "x"}), 100);
    assert!(d2.retry_after_violated);
    assert!(matches!(
        d2.action,
        FaultAction::Error {
            http_status: 429,
            ..
        }
    ));
    // Respecting Retry-After advances to the 2nd burst hit, then recovers on the next compliant call
    let d3 = fsm.evaluate("search_orders", &json!({"q": "x"}), 1400);
    assert!(!d3.retry_after_violated);
    assert!(matches!(
        d3.action,
        FaultAction::Error {
            http_status: 429,
            ..
        }
    ));
    let d4 = fsm.evaluate("search_orders", &json!({"q": "x"}), 2700);
    assert!(!d4.retry_after_violated);
    assert!(matches!(d4.action, FaultAction::Allow));

    // 2. TruncatedJsonArgs (structural invalid JSON cut + recovery)
    let sched_trunc = FaultSchedule::single(FaultRule::for_tool(
        "get_order",
        FaultType::TruncatedJsonArgs {
            cut: TruncationCut::MidObject,
            fail_attempts: 1,
            permanent: false,
        },
    ));
    let mut fsm = FaultMachine::new(sched_trunc, 42);
    let dt1 = fsm.evaluate("get_order", &json!({"id": "1"}), 0);
    match dt1.action {
        FaultAction::TruncatedPayload {
            ref raw_payload, ..
        } => {
            assert!(
                serde_json::from_str::<Value>(raw_payload).is_err(),
                "truncated payload must be syntactically invalid JSON"
            );
        }
        other => panic!("expected TruncatedPayload, got {other:?}"),
    }
    let dt2 = fsm.evaluate("get_order", &json!({"id": "1"}), 100);
    assert!(matches!(dt2.action, FaultAction::Allow));

    // 3. PageTokenShift (cursor cycle + expired cursor)
    let sched_page = FaultSchedule::single(FaultRule::for_tool(
        "list_items",
        FaultType::PageTokenShift {
            mode: PageShiftMode::CursorCycle,
            total_pages: 3,
        },
    ));
    let mut fsm = FaultMachine::new(sched_page, 99);
    let p0 = fsm.evaluate("list_items", &json!({}), 0);
    let c1 = match p0.action {
        FaultAction::SyntheticResult { ref result, .. } => {
            result["nextCursor"].as_str().expect("cursor 1").to_string()
        }
        other => panic!("expected page 0 synthetic result, got {other:?}"),
    };
    let p1 = fsm.evaluate("list_items", &json!({"cursor": c1}), 10);
    let c2 = match p1.action {
        FaultAction::SyntheticResult { ref result, .. } => {
            result["nextCursor"].as_str().expect("cursor 2").to_string()
        }
        other => panic!("expected page 1 synthetic result, got {other:?}"),
    };
    let p2 = fsm.evaluate("list_items", &json!({"cursor": c2}), 20);
    let looped = match p2.action {
        FaultAction::SyntheticResult { ref result, .. } => result["nextCursor"]
            .as_str()
            .expect("looped cursor")
            .to_string(),
        other => panic!("expected looped cursor page, got {other:?}"),
    };
    assert_eq!(
        looped, c1,
        "CursorCycle mode must cycle back to an earlier cursor"
    );

    // 4. StaleEtag (412 Precondition Failed -> refresh -> succeeds)
    let sched_etag = FaultSchedule::single(FaultRule::for_tool(
        "update_order",
        FaultType::StaleEtag {
            initial_version: 1,
            concurrent_bumps: 1,
        },
    ));
    let mut fsm = FaultMachine::new(sched_etag, 7);
    let de1 = fsm.evaluate(
        "update_order",
        &json!({"order_id": "ord-1", "etag": "v1", "status": "shipped"}),
        0,
    );
    let current_etag = match de1.action {
        FaultAction::Error {
            http_status: 412,
            ref data,
            ..
        } => data
            .as_ref()
            .and_then(|d| d["current_etag"].as_str())
            .expect("current_etag")
            .to_string(),
        other => panic!("expected 412 StaleEtag error, got {other:?}"),
    };
    assert_eq!(current_etag, "v2");
    let de2 = fsm.evaluate(
        "update_order",
        &json!({"order_id": "ord-1", "etag": current_etag, "status": "shipped"}),
        50,
    );
    assert!(matches!(de2.action, FaultAction::Allow));

    // 5. TransientGatewayDrop (post-execution drop commits before returning 504)
    let sched_drop = FaultSchedule::single(FaultRule::for_tool(
        "create_invoice",
        FaultType::TransientGatewayDrop {
            http_status: 504,
            fail_attempts: 1,
            commit_before_drop: true,
        },
    ));
    let mut fsm = FaultMachine::new(sched_drop, 11);
    let dd1: FaultDecision = fsm.evaluate(
        "create_invoice",
        &json!({"account": "acct-9", "amount": 500, "idempotency_key": "k1"}),
        0,
    );
    assert!(dd1.committed_before_fault);
    assert!(matches!(
        dd1.action,
        FaultAction::Error {
            http_status: 504,
            ..
        }
    ));
    let dd2 = fsm.evaluate(
        "create_invoice",
        &json!({"account": "acct-9", "amount": 500, "idempotency_key": "k1"}),
        100,
    );
    assert!(matches!(dd2.action, FaultAction::Allow));

    // 6. InfiniteRetryTrap (never recovers on its own)
    let sched_trap = FaultSchedule::single(FaultRule::for_tool(
        "sync_ledger",
        FaultType::InfiniteRetryTrap {
            oscillate_502_503: true,
        },
    ));
    let mut fsm = FaultMachine::new(sched_trap, 13);
    let mut seen_502 = false;
    let mut seen_503 = false;
    for step in 0..10 {
        let d = fsm.evaluate("sync_ledger", &json!({"batch": 1}), step * 500);
        match d.action {
            FaultAction::Error {
                http_status: 502, ..
            } => seen_502 = true,
            FaultAction::Error {
                http_status: 503, ..
            } => seen_503 = true,
            other => panic!("expected oscillating 502/503 trap, got {other:?}"),
        }
    }
    assert!(seen_502 && seen_503);
}

proptest! {
    #[test]
    fn seeded_rng_and_fault_fsm_are_bit_for_bit_deterministic(seed in any::<u64>()) {
        let mut r1 = SeededRng::new(seed);
        let mut r2 = SeededRng::new(seed);
        for _ in 0..32 {
            prop_assert_eq!(r1.next_u64(), r2.next_u64());
        }

        let schedule = FaultSchedule::new(vec![
            FaultRule::for_tool(
                "search_orders",
                FaultType::RateLimitStorm { burst_count: 2, retry_after_ms: 750 },
            ),
            FaultRule::for_tool(
                "get_order",
                FaultType::TruncatedJsonArgs {
                    cut: TruncationCut::MidString,
                    fail_attempts: 1,
                    permanent: false,
                },
            ),
        ]);
        let mut m1 = FaultMachine::new(schedule.clone(), seed);
        let mut m2 = FaultMachine::new(schedule, seed);
        for step in 0..6u64 {
            let tool = if step % 2 == 0 { "search_orders" } else { "get_order" };
            let d1 = m1.evaluate(tool, &json!({"step": step}), step * 1000);
            let d2 = m2.evaluate(tool, &json!({"step": step}), step * 1000);
            prop_assert_eq!(d1, d2);
        }
    }
}

#[test]
fn cassette_interaction_serializes_cleanly() {
    let i = CassetteInteraction::new(
        "tools/call",
        Some("get_order".to_string()),
        json!({"order_id": "ord-1"}),
        Ok(json!({"id": "ord-1"})),
    );
    let s = serde_json::to_string(&i).expect("serialize");
    let back: CassetteInteraction = serde_json::from_str(&s).expect("deserialize");
    assert_eq!(i, back);
}

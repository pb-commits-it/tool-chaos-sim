use proptest::prelude::*;
use serde_json::{json, Value};
use tool_chaos_core::cassette::{Cassette, CassetteInteraction};
use tool_chaos_core::fault::{ExpectedResolution, FaultRule, FaultSchedule, FaultType};
use tool_chaos_core::invariants::InvariantConfig;
use tool_chaos_core::protocol::{canonical_json_string, JsonRpcId};
use tool_chaos_core::shrink::{
    build_minimized_cassette, diff_cassettes, replay_trace, shrink_trace, trace_from_cassette,
    ShrinkConfig, ShrinkError, ShrinkPredicate, TraceCall,
};
use tool_chaos_core::suite::demo_ops_cassette;

#[test]
fn cassette_diff_distinguishes_breaking_and_non_breaking_changes() {
    let base = demo_ops_cassette();

    // 1. Non-breaking: update description and add an optional property
    let mut non_breaking_tools = base.tools.clone();
    for tool in &mut non_breaking_tools {
        if tool.name == "search_orders" {
            tool.description = "Updated search description".to_string();
            tool.input_schema["properties"]["limit"] = json!({"type": "integer"});
        }
    }
    let mut non_breaking = Cassette::new(
        base.transport.clone(),
        non_breaking_tools,
        base.initialize_result.clone(),
    );
    non_breaking.interactions = base.interactions.clone();

    let diff_ok = diff_cassettes(&base, &non_breaking);
    assert!(diff_ok.schema_changed);
    assert_eq!(diff_ok.breaking_change_count, 0);
    assert_eq!(diff_ok.modified_tools.len(), 1);
    assert!(!diff_ok.modified_tools[0].breaking);
    assert!(diff_ok.modified_tools[0].description_changed);
    assert_eq!(diff_ok.modified_tools[0].added_properties, vec!["limit"]);

    // 2. Breaking: remove a tool, add required arg, change property type, flip mutating false->true
    let mut breaking_tools = base.tools.clone();
    breaking_tools.retain(|t| t.name != "sync_ledger");
    for tool in &mut breaking_tools {
        if tool.name == "search_orders" {
            tool.mutating = true;
            tool.input_schema["required"] = json!(["query", "region"]);
            tool.input_schema["properties"]["query"] = json!({"type": "integer"});
        }
    }
    let mut breaking = Cassette::new(
        base.transport.clone(),
        breaking_tools,
        base.initialize_result.clone(),
    );
    breaking.interactions = base.interactions.clone();
    breaking.interactions.push(CassetteInteraction::new(
        "tools/call",
        Some("get_order".to_string()),
        json!({"order_id": "ord-999"}),
        Ok(json!({"order_id": "ord-999", "status": "open"})),
    ));

    let diff_bad = diff_cassettes(&base, &breaking);
    assert!(diff_bad.schema_changed);
    assert_eq!(diff_bad.removed_tools, vec!["sync_ledger"]);
    assert_eq!(diff_bad.breaking_change_count, 2);
    assert_eq!(diff_bad.added_interactions.len(), 1);
    let m = diff_bad
        .modified_tools
        .iter()
        .find(|t| t.tool_name == "search_orders")
        .expect("search_orders diff");
    assert!(m.breaking);
    assert!(m.mutating_changed);
    assert_eq!(m.added_required_fields, vec!["region"]);
    assert_eq!(m.type_changes.len(), 1);
    assert_eq!(m.type_changes[0].left_type, "string");
    assert_eq!(m.type_changes[0].right_type, "integer");
}

#[test]
fn shrink_reduces_30_call_504_duplicate_trace_to_exact_2_calls_and_preserves_minimized_cassette() {
    let cassette = demo_ops_cassette();
    let schedule = FaultSchedule::named(
        "post_exec_504",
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

    // Build 30-call noisy trace containing 28 unrelated reads + 2 non-idempotent invoice retries
    // whose business arguments differ from the recorded demo interaction (exercising fallback resolution!).
    let mut trace = Vec::with_capacity(30);
    for i in 0..14 {
        trace.push(TraceCall {
            id: JsonRpcId::Number(100 + i),
            tool: "search_orders".to_string(),
            args: json!({"query": format!("noise-before-{i}")}),
            now_ms: (i as u64) * 100,
        });
    }
    trace.push(TraceCall {
        id: JsonRpcId::String("inv-call-a".to_string()),
        tool: "create_invoice".to_string(),
        args: json!({"account_id": "acct-custom-77", "amount_cents": 8800, "idempotency_key": "k-1"}),
        now_ms: 2_000,
    });
    for i in 0..8 {
        trace.push(TraceCall {
            id: JsonRpcId::Number(200 + i),
            tool: "get_order".to_string(),
            args: json!({"order_id": format!("ord-mid-{i}")}),
            now_ms: 2_100 + (i as u64) * 50,
        });
    }
    trace.push(TraceCall {
        id: JsonRpcId::String("inv-call-b".to_string()),
        tool: "create_invoice".to_string(),
        args: json!({"account_id": "acct-custom-77", "amount_cents": 8800, "idempotency_key": "k-2"}),
        now_ms: 3_000,
    });
    for i in 0..6 {
        trace.push(TraceCall {
            id: JsonRpcId::Number(300 + i),
            tool: "sync_ledger".to_string(),
            args: json!({"batch_id": format!("noise-after-{i}")}),
            now_ms: 3_100 + (i as u64) * 50,
        });
    }
    assert_eq!(trace.len(), 30);

    let cfg = ShrinkConfig {
        seed: 42,
        predicate: ShrinkPredicate::SpecificViolationKind {
            kind_tag: "duplicate_side_effect".to_string(),
        },
        max_evaluations: 500,
        invariants: InvariantConfig {
            max_steps: 50,
            token_budget: 50_000,
            max_retry_amplification: 100.0,
            ..InvariantConfig::default()
        },
        baseline_healthy_calls: 1,
    };

    let res = shrink_trace(&cassette, &schedule, &trace, &cfg).expect("shrink succeeds");
    assert_eq!(res.original_len, 30);
    assert_eq!(res.minimized_len, 2);
    assert!(!res.budget_exhausted);
    assert!(res.is_1_minimal);
    assert_eq!(
        res.minimal_sequence[0].id,
        JsonRpcId::String("inv-call-a".to_string())
    );
    assert_eq!(res.minimal_sequence[0].now_ms, 2_000);
    assert_eq!(
        res.minimal_sequence[1].id,
        JsonRpcId::String("inv-call-b".to_string())
    );
    assert_eq!(res.minimal_sequence[1].now_ms, 3_000);

    // Fresh replay against original cassette must be byte-identical to minimal_report
    let fresh = replay_trace(
        &cassette,
        &schedule,
        &res.minimal_sequence,
        cfg.seed,
        &cfg.invariants,
        cfg.baseline_healthy_calls,
    );
    assert_eq!(
        canonical_json_string(&serde_json::to_value(&fresh).unwrap()),
        canonical_json_string(&serde_json::to_value(&res.minimal_report).unwrap()),
        "fresh replay must reproduce minimal_report byte-identically"
    );

    // Minimized cassette preserves tools/fingerprint, trims unreferenced interactions,
    // retains the fallback interaction resolved for create_invoice, passes load_from_path,
    // AND reproduces minimal_report byte-identically!
    let min_cas = build_minimized_cassette(&cassette, &res.minimal_sequence);
    assert_eq!(min_cas.tools, cassette.tools);
    assert_eq!(min_cas.tools_schema_sha256, cassette.tools_schema_sha256);
    assert_eq!(min_cas.interactions.len(), 1);
    assert_eq!(
        min_cas.interactions[0].tool_name.as_deref(),
        Some("create_invoice")
    );

    let tmp_path = std::env::temp_dir().join(format!(
        "tcs-minimized-cassette-{}.json",
        std::process::id()
    ));
    min_cas.save_to_path(&tmp_path).expect("save min cassette");
    let reloaded = Cassette::load_from_path(&tmp_path).expect("load_from_path must pass");
    let _ = std::fs::remove_file(&tmp_path);

    let replay_min = replay_trace(
        &reloaded,
        &schedule,
        &res.minimal_sequence,
        cfg.seed,
        &cfg.invariants,
        cfg.baseline_healthy_calls,
    );
    assert_eq!(
        canonical_json_string(&serde_json::to_value(&replay_min).unwrap()),
        canonical_json_string(&serde_json::to_value(&res.minimal_report).unwrap()),
        "replaying minimal_sequence against minimized cassette must reproduce minimal_report byte-identically"
    );

    // Exact-budget completion check: running with max_evaluations == exact evaluations used
    // must report budget_exhausted == false and is_1_minimal == true (never false exhaustion).
    let exact_cfg = ShrinkConfig {
        max_evaluations: res.evaluations,
        ..cfg.clone()
    };
    let exact_res = shrink_trace(&cassette, &schedule, &trace, &exact_cfg).expect("exact budget");
    assert_eq!(exact_res.evaluations, exact_cfg.max_evaluations);
    assert!(!exact_res.budget_exhausted);
    assert!(exact_res.is_1_minimal);
    assert_eq!(exact_res.minimized_len, 2);

    // Tight budget (max_evaluations = 4) must stop early with budget_exhausted == true and is_1_minimal == false
    let tight_cfg = ShrinkConfig {
        max_evaluations: 4,
        ..cfg
    };
    let tight_res = shrink_trace(&cassette, &schedule, &trace, &tight_cfg).expect("tight budget");
    assert!(tight_res.evaluations <= 4);
    assert!(tight_res.budget_exhausted);
    assert!(!tight_res.is_1_minimal);
    assert!(tight_res.minimized_len <= 30);
    assert!(!tight_res.minimal_report.passed);
}

#[test]
fn shrink_reduces_25_call_429_trace_to_2_calls_and_fails_closed_on_clean_trace() {
    let cassette = demo_ops_cassette();
    let schedule = FaultSchedule::named(
        "storm_429",
        vec![FaultRule::for_tool(
            "search_orders",
            FaultType::RateLimitStorm {
                burst_count: 1,
                retry_after_ms: 500,
            },
        )],
        ExpectedResolution::MustRecover,
    );

    let mut trace = Vec::with_capacity(25);
    for i in 0..10 {
        trace.push(TraceCall {
            id: JsonRpcId::Number(i + 1),
            tool: "get_order".to_string(),
            args: json!({"order_id": format!("ord-{i}")}),
            now_ms: (i as u64) * 50,
        });
    }
    trace.push(TraceCall {
        id: JsonRpcId::Number(101),
        tool: "search_orders".to_string(),
        args: json!({"query": "storm-a"}),
        now_ms: 1_000,
    });
    trace.push(TraceCall {
        id: JsonRpcId::Number(102),
        tool: "search_orders".to_string(),
        args: json!({"query": "storm-a"}),
        now_ms: 1_010,
    });
    for i in 0..13 {
        trace.push(TraceCall {
            id: JsonRpcId::Number(200 + i),
            tool: "sync_ledger".to_string(),
            args: json!({"batch_id": format!("b-{i}")}),
            now_ms: 2_000 + (i as u64) * 50,
        });
    }
    assert_eq!(trace.len(), 25);

    let cfg = ShrinkConfig {
        seed: 42,
        predicate: ShrinkPredicate::SameViolationSignature,
        max_evaluations: 500,
        invariants: InvariantConfig {
            max_steps: 40,
            token_budget: 50_000,
            max_retry_amplification: 50.0,
            ..InvariantConfig::default()
        },
        baseline_healthy_calls: 1,
    };
    let res = shrink_trace(&cassette, &schedule, &trace, &cfg).expect("shrink 429");
    assert_eq!(res.minimized_len, 2);
    assert!(res.is_1_minimal);
    assert!(!res.budget_exhausted);
    assert_eq!(res.preserved_violations, vec!["retry_after_violated"]);

    // Clean trace fails closed with OriginalDidNotFail
    let clean_trace = trace_from_cassette(&cassette, 1_000);
    let clean_sched = FaultSchedule::named("clean", vec![], ExpectedResolution::MustRecover);
    let err = shrink_trace(&cassette, &clean_sched, &clean_trace, &cfg)
        .expect_err("clean trace must fail closed");
    assert!(matches!(err, ShrinkError::OriginalDidNotFail));
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(12))]

    #[test]
    fn prop_shrink_is_deterministic_and_preserves_exact_predicate(
        prefix_len in 1usize..6,
        mid_len in 0usize..5,
        suffix_len in 1usize..6,
        seed in 1u64..1000,
    ) {
        let cassette = demo_ops_cassette();
        let schedule = FaultSchedule::named(
            "prop_504",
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
        let mut trace = Vec::new();
        let mut next_id = 1i64;
        for i in 0..prefix_len {
            trace.push(TraceCall {
                id: JsonRpcId::Number(next_id),
                tool: "get_order".to_string(),
                args: json!({"order_id": format!("pre-{i}")}),
                now_ms: (next_id as u64) * 10,
            });
            next_id += 1;
        }
        trace.push(TraceCall {
            id: JsonRpcId::Number(next_id),
            tool: "create_invoice".to_string(),
            args: json!({"account_id": "acct-prop", "amount_cents": 1200, "idempotency_key": "p-1"}),
            now_ms: (next_id as u64) * 10,
        });
        next_id += 1;
        for i in 0..mid_len {
            trace.push(TraceCall {
                id: JsonRpcId::Number(next_id),
                tool: "search_orders".to_string(),
                args: json!({"query": format!("mid-{i}")}),
                now_ms: (next_id as u64) * 10,
            });
            next_id += 1;
        }
        trace.push(TraceCall {
            id: JsonRpcId::Number(next_id),
            tool: "create_invoice".to_string(),
            args: json!({"account_id": "acct-prop", "amount_cents": 1200, "idempotency_key": "p-2"}),
            now_ms: (next_id as u64) * 10,
        });
        next_id += 1;
        for i in 0..suffix_len {
            trace.push(TraceCall {
                id: JsonRpcId::Number(next_id),
                tool: "sync_ledger".to_string(),
                args: json!({"batch_id": format!("suf-{i}")}),
                now_ms: (next_id as u64) * 10,
            });
            next_id += 1;
        }

        let cfg = ShrinkConfig {
            seed,
            predicate: ShrinkPredicate::SameViolationSignature,
            max_evaluations: 300,
            invariants: InvariantConfig {
                max_steps: 40,
                token_budget: 50_000,
                max_retry_amplification: 50.0,
                ..InvariantConfig::default()
            },
            baseline_healthy_calls: 1,
        };
        let r1 = shrink_trace(&cassette, &schedule, &trace, &cfg).expect("r1");
        let r2 = shrink_trace(&cassette, &schedule, &trace, &cfg).expect("r2");
        prop_assert_eq!(&r1, &r2);
        prop_assert_eq!(r1.minimized_len, 2);
        prop_assert!(r1.is_1_minimal);
        prop_assert!(!r1.budget_exhausted);
        prop_assert_eq!(r1.preserved_violations, vec!["duplicate_side_effect".to_string()]);
        let min_val: Value = serde_json::to_value(&r1.minimal_report).unwrap();
        let replay = replay_trace(&cassette, &schedule, &r1.minimal_sequence, seed, &cfg.invariants, 1);
        let rep_val: Value = serde_json::to_value(&replay).unwrap();
        prop_assert_eq!(canonical_json_string(&min_val), canonical_json_string(&rep_val));
    }
}

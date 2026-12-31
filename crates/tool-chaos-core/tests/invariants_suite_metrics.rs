use serde_json::json;
use std::time::Instant;
use tool_chaos_core::fault::{ExpectedResolution, FaultRule, FaultSchedule, FaultType};
use tool_chaos_core::invariants::{InvariantConfig, ViolationKind};
use tool_chaos_core::metrics::SuiteRuntimeMode;
use tool_chaos_core::protocol::{JsonRpcId, JsonRpcRequest};
use tool_chaos_core::runtime::{
    NaiveRuntime, ResilientRuntime, ScenarioTask, SimulationEngine, ToolRuntime,
};
use tool_chaos_core::session::{ChaosSession, SessionDispatch};
use tool_chaos_core::suite::{demo_ops_cassette, run_chaos_suite, SuiteConfig};

struct TrivialAbortRuntime;

impl ToolRuntime for TrivialAbortRuntime {
    fn name(&self) -> &'static str {
        "trivial_abort"
    }

    fn run(
        &self,
        _task: &ScenarioTask,
        _session: &mut ChaosSession,
    ) -> tool_chaos_core::runtime::RuntimeResolution {
        tool_chaos_core::runtime::RuntimeResolution::BoundedAbort {
            reason: "gave up immediately".to_string(),
        }
    }
}

#[test]
fn five_hundred_seeded_scenarios_separate_resilient_from_naive_under_4s() {
    let config = SuiteConfig {
        scenarios: 500,
        seed: 20_261_223,
        runtime_mode: SuiteRuntimeMode::Compare,
        invariants: InvariantConfig::default(),
        include_scenario_details: true,
    };

    let t0 = Instant::now();
    let report1 = run_chaos_suite(&config);
    let elapsed = t0.elapsed();
    if std::env::var("TOOL_CHAOS_ENFORCE_PERF_BUDGET").as_deref() == Ok("1") {
        assert!(
            elapsed.as_secs_f64() < 4.0,
            "500 seeded chaos scenarios took {:.3}s (budget < 4.0s)",
            elapsed.as_secs_f64()
        );
    }

    let report2 = run_chaos_suite(&config);
    assert_eq!(
        report1.deterministic_sha256, report2.deterministic_sha256,
        "identical seed must yield bit-for-bit identical deterministic_sha256"
    );

    let resilient = report1.resilient.as_ref().expect("resilient summary");
    let naive = report1.naive.as_ref().expect("naive summary");

    assert_eq!(resilient.total_scenarios, 500);
    assert_eq!(
        resilient.passed_scenarios, 500,
        "ResilientRuntime must pass 500/500 scenarios; failed={}",
        resilient.failed_scenarios
    );
    assert_eq!(resilient.duplicate_side_effects, 0);
    assert_eq!(resilient.retry_after_violations, 0);

    // NaiveRuntime must fail across all 7 fault families with elevated amplification
    assert_eq!(naive.total_scenarios, 500);
    assert!(
        naive.failed_scenarios >= 350,
        "NaiveRuntime should fail the majority of fault scenarios, got failed={}",
        naive.failed_scenarios
    );
    assert_eq!(naive.by_family.len(), 7);
    assert!(
        naive.by_family.values().all(|f| f.failed > 0),
        "NaiveRuntime must trigger invariant failures in every fault family"
    );
    assert!(
        naive.duplicate_side_effects > 0,
        "NaiveRuntime must trigger duplicate side effects on post-execution drops"
    );
    assert!(
        naive.retry_after_violations > 0,
        "NaiveRuntime must trigger Retry-After violations on 429 storms"
    );
    assert!(
        naive.retry_amplification.p95 > resilient.retry_amplification.p95 * 2.0,
        "Naive p95 amplification ({:.2}x) must substantially exceed Resilient ({:.2}x)",
        naive.retry_amplification.p95,
        resilient.retry_amplification.p95
    );

    // Combined step-transition coverage >= 95%
    assert!(
        report1.combined_coverage.coverage_pct >= 95.0,
        "combined step-transition coverage {:.1}% < 95% ({}/{})",
        report1.combined_coverage.coverage_pct,
        report1.combined_coverage.covered_count,
        report1.combined_coverage.reachable_count
    );
}

#[test]
fn trivial_abort_runtime_cannot_cheat_must_recover_scenarios() {
    let cassette = demo_ops_cassette();
    let schedule = FaultSchedule::named(
        "transient_429",
        vec![FaultRule::for_tool(
            "search_orders",
            FaultType::RateLimitStorm {
                burst_count: 1,
                retry_after_ms: 500,
            },
        )],
        ExpectedResolution::MustRecover,
    );
    let task = ScenarioTask::SingleRead {
        tool: "search_orders".to_string(),
        args: json!({"query": "priority"}),
    };
    let rep = SimulationEngine::run_scenario(
        "cheat-check",
        7,
        "rate_limit_storm",
        &cassette,
        schedule,
        &task,
        InvariantConfig::default(),
        &TrivialAbortRuntime,
    );
    assert!(
        !rep.passed,
        "MustRecover scenario must reject immediate abort"
    );
    assert!(rep
        .violations
        .iter()
        .any(|v| matches!(v, ViolationKind::UnexpectedResolution { .. })));

    let ok_rep = SimulationEngine::run_scenario(
        "resilient-check",
        7,
        "rate_limit_storm",
        &cassette,
        FaultSchedule::named(
            "transient_429",
            vec![FaultRule::for_tool(
                "search_orders",
                FaultType::RateLimitStorm {
                    burst_count: 1,
                    retry_after_ms: 500,
                },
            )],
            ExpectedResolution::MustRecover,
        ),
        &task,
        InvariantConfig::default(),
        &ResilientRuntime::default(),
    );
    assert!(ok_rep.passed);
    let bad_rep = SimulationEngine::run_scenario(
        "naive-check",
        7,
        "rate_limit_storm",
        &cassette,
        FaultSchedule::named(
            "transient_429",
            vec![FaultRule::for_tool(
                "search_orders",
                FaultType::RateLimitStorm {
                    burst_count: 1,
                    retry_after_ms: 500,
                },
            )],
            ExpectedResolution::MustRecover,
        ),
        &task,
        InvariantConfig::default(),
        &NaiveRuntime,
    );
    assert!(!bad_rep.passed);
}

#[test]
fn chaos_session_enforces_idempotency_conflict_and_offline_mcp_lifecycle() {
    let cassette = demo_ops_cassette();
    let schedule = FaultSchedule::named(
        "post_exec_drop",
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
    let mut session = ChaosSession::new(cassette, schedule, 42, InvariantConfig::default(), 1);

    // Offline MCP lifecycle: initialize + ping + tools/list
    let init = session.handle_request(
        &JsonRpcRequest::new(JsonRpcId::Number(1), "initialize", Some(json!({}))),
        0,
    );
    assert!(matches!(
        init,
        SessionDispatch::JsonRpc {
            http_status: 200,
            ..
        }
    ));

    let ping = session.handle_request(&JsonRpcRequest::new(JsonRpcId::Number(2), "ping", None), 10);
    assert!(matches!(
        ping,
        SessionDispatch::JsonRpc {
            http_status: 200,
            ..
        }
    ));

    // Attempt 1: create_invoice commits then drops with 504
    let r1 = session.handle_request(
        &JsonRpcRequest::new(
            JsonRpcId::Number(3),
            "tools/call",
            Some(json!({
                "name": "create_invoice",
                "arguments": {"account_id": "acct-7", "amount_cents": 2500, "idempotency_key": "inv-key-1"}
            })),
        ),
        20,
    );
    assert!(matches!(
        r1,
        SessionDispatch::JsonRpc {
            http_status: 504,
            ..
        }
    ));

    // Attempt 2: same idempotency_key + same args -> deduplicated 200 (0 duplicate side effects!)
    let r2 = session.handle_request(
        &JsonRpcRequest::new(
            JsonRpcId::Number(4),
            "tools/call",
            Some(json!({
                "name": "create_invoice",
                "arguments": {"account_id": "acct-7", "amount_cents": 2500, "idempotency_key": "inv-key-1"}
            })),
        ),
        120,
    );
    assert!(matches!(
        r2,
        SessionDispatch::JsonRpc {
            http_status: 200,
            ..
        }
    ));
    assert_eq!(session.invariants().duplicate_side_effects(), 0);

    // Attempt 3: reuse SAME idempotency_key with DIFFERENT amount -> 409 Conflict!
    let r3 = session.handle_request(
        &JsonRpcRequest::new(
            JsonRpcId::Number(5),
            "tools/call",
            Some(json!({
                "name": "create_invoice",
                "arguments": {"account_id": "acct-7", "amount_cents": 9999, "idempotency_key": "inv-key-1"}
            })),
        ),
        200,
    );
    assert!(matches!(
        r3,
        SessionDispatch::JsonRpc {
            http_status: 409,
            ..
        }
    ));
    assert!(session
        .invariants()
        .violations()
        .iter()
        .any(|v| matches!(v, ViolationKind::IdempotencyKeyConflict { .. })));
}

#[test]
fn suite_coverage_emits_ordered_18_canonical_keys() {
    use tool_chaos_core::metrics::{canonical_reachable_transitions, StepTransition};

    let config = SuiteConfig {
        scenarios: 500,
        seed: 20_261_223,
        runtime_mode: SuiteRuntimeMode::Compare,
        invariants: InvariantConfig::default(),
        include_scenario_details: false,
    };
    let report = run_chaos_suite(&config);
    let expected: Vec<String> = canonical_reachable_transitions()
        .iter()
        .map(StepTransition::key)
        .collect();

    assert_eq!(expected.len(), 18);
    assert_eq!(report.combined_coverage.canonical_keys.len(), 18);
    assert_eq!(report.combined_coverage.canonical_keys, expected);
    for key in &report.combined_coverage.canonical_keys {
        let count = report
            .combined_coverage
            .counts
            .get(key)
            .copied()
            .unwrap_or(0);
        assert!(
            count > 0,
            "canonical transition key `{key}` must be observed at least once in 500-scenario suite"
        );
    }
}

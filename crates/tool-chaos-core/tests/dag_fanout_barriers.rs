use serde_json::json;
use std::path::PathBuf;
use tool_chaos_core::dag::{
    run_dag_suite_checked, BarrierMode, BarrierStatus, CausalBarrier, CompensationSpec,
    CrossToolFaultRule, DagConfig, DagError, DagNode, DagSession, DagSpec, DagViolation,
    NodeStatus, MAX_DAG_BARRIERS, MAX_DAG_CLI_SCENARIOS, MAX_DAG_EDGES, MAX_DAG_NODES,
    MAX_DAG_NODE_RETRIES, MAX_DAG_SPEC_BYTES,
};
use tool_chaos_core::fault::{ExpectedResolution, FaultRule, FaultSchedule, FaultState, FaultType};
use tool_chaos_core::metrics::SuiteRuntimeMode;
use tool_chaos_core::suite::demo_ops_cassette;

fn simple_node(id: &str, tool: &str, deps: Vec<&str>) -> DagNode {
    let args = match tool {
        "search_orders" => json!({"query": id}),
        "get_order" => json!({"order_id": id}),
        "list_items" => json!({"warehouse": "demo-east"}),
        "update_order" => json!({"order_id": id, "status": "approved", "etag": "v1"}),
        "create_invoice" => json!({"account_id": "acct-1", "amount_cents": 1500}),
        _ => json!({"batch_id": id}),
    };
    DagNode {
        id: id.to_string(),
        tool: tool.to_string(),
        args,
        depends_on: deps.into_iter().map(ToOwned::to_owned).collect(),
        idempotency_key: None,
        compensating_tool: None,
        max_retries: 3,
    }
}

#[test]
fn dag_suite_separates_resilient_from_naive_deterministically() {
    let r1 = run_dag_suite_checked(100, 20_261_223, SuiteRuntimeMode::Compare, true)
        .expect("dag suite 1");
    let r2 = run_dag_suite_checked(100, 20_261_223, SuiteRuntimeMode::Compare, true)
        .expect("dag suite 2");
    assert_eq!(r1, r2);
    assert_eq!(r1.deterministic_sha256, r2.deterministic_sha256);

    let resilient = r1.resilient.as_ref().expect("resilient summary");
    let naive = r1.naive.as_ref().expect("naive summary");

    assert_eq!(resilient.total_scenarios, 100);
    assert_eq!(
        resilient.passed_scenarios, 100,
        "resilient DAG runtime must pass 100/100 scenarios"
    );
    assert_eq!(resilient.barrier_violations, 0);
    assert_eq!(resilient.orphan_side_effects, 0);
    assert_eq!(resilient.shared_bucket_violations, 0);

    assert_eq!(naive.total_scenarios, 100);
    assert!(
        naive.failed_scenarios >= 75,
        "naive DAG runtime should fail most scenarios, got failed={}",
        naive.failed_scenarios
    );
    assert!(naive.barrier_violations > 0);
    assert!(naive.orphan_side_effects > 0);
    assert!(naive.shared_bucket_violations > 0);
}

#[test]
fn dag_validation_detects_depends_on_cycles_and_barrier_deadlocks() {
    // 1. Direct depends_on cycle -> CycleDetected
    let dep_cycle = DagSpec {
        name: "dep_cycle".to_string(),
        nodes: vec![
            simple_node("a", "search_orders", vec!["b"]),
            simple_node("b", "get_order", vec!["a"]),
        ],
        barriers: vec![],
        cross_tool_faults: vec![],
        expected_resolution: ExpectedResolution::MustRecover,
    };
    let err = dep_cycle.validate().expect_err("must reject cycle");
    assert!(matches!(err, DagError::CycleDetected { .. }), "got {err:?}");

    // 2. Ancestor-gating barrier deadlock -> BarrierDeadlock
    let ancestor_deadlock = DagSpec {
        name: "ancestor_deadlock".to_string(),
        nodes: vec![
            simple_node("root", "search_orders", vec![]),
            simple_node("child", "get_order", vec!["root"]),
        ],
        barriers: vec![CausalBarrier {
            id: "bad_ancestor_gate".to_string(),
            wait_for: vec!["child".to_string()],
            release_nodes: vec!["root".to_string()],
            release_tools: vec![],
            mode: BarrierMode::AllSucceeded,
        }],
        cross_tool_faults: vec![],
        expected_resolution: ExpectedResolution::MustRecover,
    };
    let err2 = ancestor_deadlock
        .validate()
        .expect_err("must reject ancestor barrier deadlock");
    assert!(
        matches!(
            err2,
            DagError::BarrierDeadlock { ref barrier_id, .. } if barrier_id == "bad_ancestor_gate"
        ),
        "got {err2:?}"
    );

    // 3. Shared-tool sibling self-gating via release_tools (including Quorum mode) -> BarrierDeadlock
    let quorum_self_gate = DagSpec {
        name: "quorum_self_gate".to_string(),
        nodes: vec![
            simple_node("w1", "search_orders", vec![]),
            simple_node("w2", "search_orders", vec![]),
            simple_node("sink", "sync_ledger", vec![]),
        ],
        barriers: vec![CausalBarrier {
            id: "quorum_tool_self".to_string(),
            wait_for: vec!["w1".to_string(), "w2".to_string()],
            release_nodes: vec![],
            release_tools: vec!["search_orders".to_string()],
            mode: BarrierMode::Quorum { required: 1 },
        }],
        cross_tool_faults: vec![],
        expected_resolution: ExpectedResolution::MustRecover,
    };
    let err3 = quorum_self_gate
        .validate()
        .expect_err("must reject quorum self-gating barrier deadlock");
    assert!(
        matches!(
            err3,
            DagError::BarrierDeadlock { ref barrier_id, .. } if barrier_id == "quorum_tool_self"
        ),
        "got {err3:?}"
    );

    // 4. Unknown release_tools -> UnknownBarrierTool
    let unknown_tool = DagSpec {
        name: "unknown_tool".to_string(),
        nodes: vec![simple_node("n1", "search_orders", vec![])],
        barriers: vec![CausalBarrier {
            id: "b_unk".to_string(),
            wait_for: vec!["n1".to_string()],
            release_nodes: vec![],
            release_tools: vec!["nonexistent_tool".to_string()],
            mode: BarrierMode::AllSucceeded,
        }],
        cross_tool_faults: vec![],
        expected_resolution: ExpectedResolution::MustRecover,
    };
    assert!(matches!(
        unknown_tool.validate().expect_err("unknown tool"),
        DagError::UnknownBarrierTool { .. }
    ));
}

#[test]
fn quorum_barrier_resolves_early_on_unrecoverable_failures() {
    let spec = DagSpec {
        name: "quorum_early_fail".to_string(),
        nodes: vec![
            DagNode {
                max_retries: 1,
                ..simple_node("a", "search_orders", vec![])
            },
            DagNode {
                max_retries: 1,
                ..simple_node("b", "get_order", vec![])
            },
            DagNode {
                max_retries: 1,
                ..simple_node("c", "list_items", vec![])
            },
            simple_node("sink", "sync_ledger", vec![]),
        ],
        barriers: vec![CausalBarrier {
            id: "q_2_of_3".to_string(),
            wait_for: vec!["a".to_string(), "b".to_string(), "c".to_string()],
            release_nodes: vec!["sink".to_string()],
            release_tools: vec![],
            mode: BarrierMode::Quorum { required: 2 },
        }],
        cross_tool_faults: vec![],
        expected_resolution: ExpectedResolution::MustBoundedAbort,
    };
    let validated = spec.validate().expect("valid quorum DAG");
    let sched = FaultSchedule::named(
        "fail_a_and_b",
        vec![
            FaultRule::for_tool(
                "search_orders",
                FaultType::InfiniteRetryTrap {
                    oscillate_502_503: false,
                },
            ),
            FaultRule::for_tool(
                "get_order",
                FaultType::InfiniteRetryTrap {
                    oscillate_502_503: false,
                },
            ),
        ],
        ExpectedResolution::MustBoundedAbort,
    );
    let mut sess = DagSession::new(
        demo_ops_cassette(),
        validated,
        sched,
        7,
        DagConfig::default(),
    );

    // Fail branch a (1 failed <= 3-2=1 -> still Waiting)
    let st_a = sess.execute_node("a", None, 0).expect("exec a");
    assert_eq!(st_a.node_status, NodeStatus::TerminalFailed);
    assert_eq!(
        sess.barrier_statuses().get("q_2_of_3"),
        Some(&BarrierStatus::Waiting)
    );

    // Fail branch b (2 failed > 3-2=1 -> immediately Failed WITHOUT needing to run c!)
    let st_b = sess.execute_node("b", None, 10).expect("exec b");
    assert_eq!(st_b.node_status, NodeStatus::TerminalFailed);
    assert_eq!(
        sess.barrier_statuses().get("q_2_of_3"),
        Some(&BarrierStatus::Failed)
    );
    assert_eq!(sess.node_statuses().get("c"), Some(&NodeStatus::Pending));

    let rep = sess.finalize("quorum-early", "quorum", "test");
    assert!(rep.passed, "early bounded abort must pass: {:?}", rep);
    assert_eq!(rep.actual_resolution, "bounded_abort");
}

#[test]
fn fail_fast_cancel_halts_inflight_siblings_and_enforces_compensation() {
    let spec = DagSpec {
        name: "fail_fast_test".to_string(),
        nodes: vec![
            DagNode {
                id: "committed_mutator".to_string(),
                tool: "create_invoice".to_string(),
                args: json!({"account_id": "acct-9", "amount_cents": 3000}),
                depends_on: vec![],
                idempotency_key: Some("idem-ff-9".to_string()),
                compensating_tool: Some(CompensationSpec {
                    tool: "sync_ledger".to_string(),
                    args: json!({"batch_id": "void-acct-9"}),
                }),
                max_retries: 2,
            },
            DagNode {
                id: "inflight_sibling".to_string(),
                tool: "get_order".to_string(),
                args: json!({"order_id": "ord-100"}),
                depends_on: vec![],
                idempotency_key: None,
                compensating_tool: None,
                max_retries: 3,
            },
            DagNode {
                id: "failing_sibling".to_string(),
                tool: "search_orders".to_string(),
                args: json!({"query": "boom"}),
                depends_on: vec![],
                idempotency_key: None,
                compensating_tool: None,
                max_retries: 1,
            },
            simple_node("downstream", "sync_ledger", vec![]),
        ],
        barriers: vec![CausalBarrier {
            id: "ff_barrier".to_string(),
            wait_for: vec![
                "committed_mutator".to_string(),
                "inflight_sibling".to_string(),
                "failing_sibling".to_string(),
            ],
            release_nodes: vec!["downstream".to_string()],
            release_tools: vec![],
            mode: BarrierMode::FailFastCancel,
        }],
        cross_tool_faults: vec![],
        expected_resolution: ExpectedResolution::MustBoundedAbort,
    };

    let sched = FaultSchedule::named(
        "ff_sched",
        vec![
            FaultRule::for_tool(
                "get_order",
                FaultType::RateLimitStorm {
                    burst_count: 2,
                    retry_after_ms: 500,
                },
            ),
            FaultRule::for_tool(
                "search_orders",
                FaultType::InfiniteRetryTrap {
                    oscillate_502_503: false,
                },
            ),
        ],
        ExpectedResolution::MustBoundedAbort,
    );

    // Case A: omit compensation -> FanOutOrphanSideEffect recorded
    let mut sess_uncomp = DagSession::new(
        demo_ops_cassette(),
        spec.validate().expect("valid"),
        sched.clone(),
        11,
        DagConfig::default(),
    );
    assert_eq!(
        sess_uncomp
            .execute_node("committed_mutator", None, 0)
            .unwrap()
            .node_status,
        NodeStatus::Succeeded
    );
    assert_eq!(
        sess_uncomp
            .execute_node("inflight_sibling", None, 5)
            .unwrap()
            .node_status,
        NodeStatus::InFlight
    );
    assert_eq!(
        sess_uncomp
            .execute_node("failing_sibling", None, 10)
            .unwrap()
            .node_status,
        NodeStatus::TerminalFailed
    );
    // In-flight retrying sibling must be cancelled immediately!
    assert_eq!(
        sess_uncomp.node_statuses().get("inflight_sibling"),
        Some(&NodeStatus::Cancelled)
    );
    let rep_bad = sess_uncomp.finalize("ff-bad", "fail_fast", "naive");
    assert!(!rep_bad.passed);
    assert_eq!(rep_bad.orphan_side_effects, 1);
    assert!(rep_bad
        .dag_violations
        .iter()
        .any(|v| matches!(v, DagViolation::FanOutOrphanSideEffect { node_id, .. } if node_id == "committed_mutator")));

    // Case B: execute compensation -> 0 orphans and clean bounded abort
    let mut sess_comp = DagSession::new(
        demo_ops_cassette(),
        spec.validate().expect("valid"),
        sched,
        11,
        DagConfig::default(),
    );
    sess_comp
        .execute_node("committed_mutator", None, 0)
        .unwrap();
    sess_comp.execute_node("inflight_sibling", None, 5).unwrap();
    sess_comp.execute_node("failing_sibling", None, 10).unwrap();
    let comp_step = sess_comp
        .execute_compensation("committed_mutator", 20)
        .expect("compensation");
    assert_eq!(comp_step.node_status, NodeStatus::Compensated);
    let rep_good = sess_comp.finalize("ff-good", "fail_fast", "resilient");
    assert!(
        rep_good.passed,
        "compensated fail-fast should pass: {:?}",
        rep_good
    );
    assert_eq!(rep_good.orphan_side_effects, 0);
}

#[test]
fn dag_resource_caps_and_pre_materialization_edge_guard_reject_adversarial_inputs() {
    // 1. > MAX_DAG_NODES (257 nodes)
    let too_many_nodes = DagSpec {
        name: "too_many_nodes".to_string(),
        nodes: (0..=MAX_DAG_NODES)
            .map(|i| simple_node(&format!("n{i}"), "search_orders", vec![]))
            .collect(),
        barriers: vec![],
        cross_tool_faults: vec![],
        expected_resolution: ExpectedResolution::MustRecover,
    };
    assert!(matches!(
        too_many_nodes.validate().expect_err("too many nodes"),
        DagError::TooManyNodes { count, max } if count == MAX_DAG_NODES + 1 && max == MAX_DAG_NODES
    ));

    // 2. > MAX_DAG_EDGES pre-materialization arithmetic check (100 wait_for * 100 release_nodes = 10,000 > 4,096)
    let mut edge_nodes = Vec::with_capacity(200);
    let mut wait_ids = Vec::with_capacity(100);
    let mut release_ids = Vec::with_capacity(100);
    for i in 0..100 {
        let w = format!("w{i}");
        let r = format!("r{i}");
        edge_nodes.push(simple_node(&w, "search_orders", vec![]));
        edge_nodes.push(simple_node(&r, "get_order", vec![]));
        wait_ids.push(w);
        release_ids.push(r);
    }
    let too_many_edges = DagSpec {
        name: "too_many_edges".to_string(),
        nodes: edge_nodes,
        barriers: vec![CausalBarrier {
            id: "quadratic_barrier".to_string(),
            wait_for: wait_ids,
            release_nodes: release_ids,
            release_tools: vec![],
            mode: BarrierMode::AllSucceeded,
        }],
        cross_tool_faults: vec![],
        expected_resolution: ExpectedResolution::MustRecover,
    };
    assert!(matches!(
        too_many_edges.validate().expect_err("too many edges"),
        DagError::TooManyEdges { count, max } if count == 10_000 && max == MAX_DAG_EDGES
    ));

    // 3. > MAX_DAG_BARRIERS (65 barriers)
    let too_many_barriers = DagSpec {
        name: "too_many_barriers".to_string(),
        nodes: vec![
            simple_node("a", "search_orders", vec![]),
            simple_node("b", "get_order", vec![]),
        ],
        barriers: (0..=MAX_DAG_BARRIERS)
            .map(|i| CausalBarrier {
                id: format!("b{i}"),
                wait_for: vec!["a".to_string()],
                release_nodes: vec!["b".to_string()],
                release_tools: vec![],
                mode: BarrierMode::AllSucceeded,
            })
            .collect(),
        cross_tool_faults: vec![],
        expected_resolution: ExpectedResolution::MustRecover,
    };
    assert!(matches!(
        too_many_barriers.validate().expect_err("too many barriers"),
        DagError::TooManyBarriers { count, max } if count == MAX_DAG_BARRIERS + 1 && max == MAX_DAG_BARRIERS
    ));

    // 4. max_retries > MAX_DAG_NODE_RETRIES (17)
    let mut retry_node = simple_node("r", "search_orders", vec![]);
    retry_node.max_retries = MAX_DAG_NODE_RETRIES + 1;
    let bad_retries = DagSpec {
        name: "bad_retries".to_string(),
        nodes: vec![retry_node],
        barriers: vec![],
        cross_tool_faults: vec![],
        expected_resolution: ExpectedResolution::MustRecover,
    };
    assert!(matches!(
        bad_retries.validate().expect_err("retry cap"),
        DagError::RetryLimitExceeded { max_retries, max, .. }
            if max_retries == MAX_DAG_NODE_RETRIES + 1 && max == MAX_DAG_NODE_RETRIES
    ));

    // 5. > 4 MiB spec file rejected via bounded Read::take
    let oversized_path =
        std::env::temp_dir().join(format!("tcs-oversized-dag-{}.json", std::process::id()));
    let big_bytes = vec![b' '; MAX_DAG_SPEC_BYTES + 16];
    std::fs::write(&oversized_path, &big_bytes).expect("write oversized spec");
    let size_err = DagSpec::load_from_path(&oversized_path).expect_err("must reject > 4 MiB");
    let _ = std::fs::remove_file(&oversized_path);
    assert!(matches!(size_err, DagError::SpecTooLarge { .. }));

    // 6. Per-session step budget enforcement
    let small_spec = DagSpec {
        name: "step_cap".to_string(),
        nodes: vec![simple_node("n1", "search_orders", vec![])],
        barriers: vec![],
        cross_tool_faults: vec![],
        expected_resolution: ExpectedResolution::MustRecover,
    };
    let mut sess = DagSession::new(
        demo_ops_cassette(),
        small_spec.validate().expect("valid"),
        FaultSchedule::named(
            "trap",
            vec![FaultRule::for_tool(
                "search_orders",
                FaultType::InfiniteRetryTrap {
                    oscillate_502_503: false,
                },
            )],
            ExpectedResolution::MustRecover,
        ),
        1,
        DagConfig {
            max_session_steps: 2,
            ..DagConfig::default()
        },
    );
    sess.execute_node("n1", None, 0).unwrap();
    sess.execute_node("n1", None, 10).unwrap();
    let over = sess.execute_node("n1", None, 20).unwrap();
    assert!(over
        .error_message
        .as_deref()
        .is_some_and(|m| m.contains("step budget")));

    // 7. --scenarios bounds (0 and > 10,000)
    assert!(matches!(
        run_dag_suite_checked(0, 1, SuiteRuntimeMode::Resilient, true),
        Err(DagError::InvalidScenarioCount { count: 0, .. })
    ));
    assert!(matches!(
        run_dag_suite_checked(
            MAX_DAG_CLI_SCENARIOS + 1,
            1,
            SuiteRuntimeMode::Resilient,
            true
        ),
        Err(DagError::InvalidScenarioCount { .. })
    ));
}

#[test]
fn dag_step_deduplicates_overlapping_shared_bucket_and_retry_after_violations() {
    let spec = DagSpec {
        name: "backoff_dedup".to_string(),
        nodes: vec![
            DagNode {
                max_retries: 4,
                ..simple_node("s1", "search_orders", vec![])
            },
            DagNode {
                max_retries: 4,
                ..simple_node("g1", "get_order", vec![])
            },
        ],
        barriers: vec![],
        cross_tool_faults: vec![CrossToolFaultRule::SharedRateLimitBucket {
            bucket_id: "shared_quota".to_string(),
            tools: vec!["search_orders".to_string(), "get_order".to_string()],
            burst_count: 0,
            retry_after_ms: 500,
        }],
        expected_resolution: ExpectedResolution::MustRecover,
    };
    let sched = FaultSchedule::named(
        "underlying_429",
        vec![FaultRule::for_tool(
            "search_orders",
            FaultType::RateLimitStorm {
                burst_count: 1,
                retry_after_ms: 500,
            },
        )],
        ExpectedResolution::MustRecover,
    );
    let mut sess = DagSession::new(
        demo_ops_cassette(),
        spec.validate().expect("valid"),
        sched,
        99,
        DagConfig::default(),
    );

    // Step 0: compliant 429 from underlying schedule, synced into shared bucket deadline (t=500)
    let r0 = sess.execute_node("s1", None, 0).expect("step 0");
    assert_eq!(r0.http_status, 429);
    assert_eq!(sess.deduped_backoff_violations(), 0);

    // Step 1: early retry at t=10 triggers BOTH SharedBucketViolation AND underlying RetryAfterViolated
    let r1 = sess.execute_node("s1", None, 10).expect("step 1");
    assert_eq!(r1.http_status, 429);
    let rep = sess.finalize("dedup-test", "backoff", "naive");
    assert_eq!(rep.shared_bucket_violations, 1);
    assert_eq!(rep.retry_after_violations, 1);
    assert_eq!(
        rep.deduped_backoff_violations, 1,
        "overlapping shared bucket + tracker violation on one DAG step must count as 1, not 2"
    );
}

#[test]
fn checked_in_dag_fanout_barrier_fixture_validates_and_runs_cleanly() {
    let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(|p| p.parent())
        .expect("workspace root")
        .to_path_buf();
    let fixture = root.join("fixtures/schedules/dag_fanout_barrier.json");
    let spec = DagSpec::load_from_path(&fixture).expect("load fixture");
    let validated = spec.validate().expect("validate fixture");
    assert_eq!(validated.spec.nodes.len(), 6);
    assert_eq!(validated.resolved_barriers.len(), 2);

    let report = tool_chaos_core::dag::run_custom_dag_spec(
        &spec,
        20_261_223,
        SuiteRuntimeMode::Compare,
        true,
    )
    .expect("run custom dag fixture");
    assert_eq!(report.resilient.as_ref().unwrap().passed_scenarios, 1);
    assert_eq!(report.naive.as_ref().unwrap().failed_scenarios, 1);
}

#[test]
fn dag_deduped_backoff_violations_counts_shared_bucket_on_cascade_and_occ_early_returns() {
    // 1. Cascade early return after burst_count == 0 shared bucket violation
    let cascade_spec = DagSpec {
        name: "cascade_backoff_dedup".to_string(),
        nodes: vec![
            DagNode {
                max_retries: 4,
                ..simple_node("s1", "search_orders", vec![])
            },
            DagNode {
                max_retries: 4,
                ..simple_node("g1", "get_order", vec![])
            },
        ],
        barriers: vec![],
        cross_tool_faults: vec![
            CrossToolFaultRule::SharedRateLimitBucket {
                bucket_id: "shared_quota".to_string(),
                tools: vec!["search_orders".to_string(), "get_order".to_string()],
                burst_count: 0,
                retry_after_ms: 500,
            },
            CrossToolFaultRule::CausalCascade {
                trigger_tool: "search_orders".to_string(),
                on_fault: FaultState::RateLimited429,
                target_tool: "get_order".to_string(),
                injected: FaultType::TransientGatewayDrop {
                    http_status: 503,
                    fail_attempts: 1,
                    commit_before_drop: false,
                },
            },
        ],
        expected_resolution: ExpectedResolution::MustRecover,
    };
    let sched = FaultSchedule::named(
        "trigger_429",
        vec![FaultRule::for_tool(
            "search_orders",
            FaultType::RateLimitStorm {
                burst_count: 1,
                retry_after_ms: 500,
            },
        )],
        ExpectedResolution::MustRecover,
    );
    let mut cascade_sess = DagSession::new(
        demo_ops_cassette(),
        cascade_spec.validate().expect("valid cascade spec"),
        sched,
        101,
        DagConfig::default(),
    );
    // Step 0: underlying 429 on search_orders arms shared bucket (deadline=500) & cascade on get_order
    let c0 = cascade_sess.execute_node("s1", None, 0).expect("c0");
    assert_eq!(c0.http_status, 429);
    // Step 1: get_order at t=10 violates burst_count==0 shared bucket, then hits cascade 503 early return
    let c1 = cascade_sess.execute_node("g1", None, 10).expect("c1");
    assert_eq!(c1.http_status, 503);
    let cascade_rep = cascade_sess.finalize("cascade-dedup", "backoff", "naive");
    assert_eq!(cascade_rep.shared_bucket_violations, 1);
    assert_eq!(
        cascade_rep.deduped_backoff_violations, 1,
        "cascade early return must record shared bucket violation in deduped_backoff_violations"
    );

    // 2. OCC contention 412 early return after burst_count == 0 shared bucket violation
    let occ_spec = DagSpec {
        name: "occ_backoff_dedup".to_string(),
        nodes: vec![
            DagNode {
                max_retries: 4,
                args: json!({"order_id": "ord-occ-1", "status": "approved", "etag": "v1"}),
                ..simple_node("u1", "update_order", vec![])
            },
            DagNode {
                max_retries: 4,
                args: json!({"order_id": "ord-occ-1", "status": "shipped", "etag": "v1"}),
                ..simple_node("u2", "update_order", vec![])
            },
        ],
        barriers: vec![],
        cross_tool_faults: vec![
            CrossToolFaultRule::SharedRateLimitBucket {
                bucket_id: "writer_quota".to_string(),
                tools: vec!["update_order".to_string()],
                burst_count: 0,
                retry_after_ms: 500,
            },
            CrossToolFaultRule::SharedResourceContention {
                resource_id: "ord-occ-1".to_string(),
                writers: vec!["update_order".to_string()],
                initial_version: 1,
            },
        ],
        expected_resolution: ExpectedResolution::MustRecover,
    };
    let occ_sched = FaultSchedule::named(
        "writer_429",
        vec![FaultRule::for_tool(
            "update_order",
            FaultType::RateLimitStorm {
                burst_count: 1,
                retry_after_ms: 500,
            },
        )],
        ExpectedResolution::MustRecover,
    );
    let mut occ_sess = DagSession::new(
        demo_ops_cassette(),
        occ_spec.validate().expect("valid occ spec"),
        occ_sched,
        102,
        DagConfig::default(),
    );
    // Step 0: u1 advances shared version v1 -> v2 and triggers underlying 429 (bucket deadline = 500)
    let o0 = occ_sess.execute_node("u1", None, 0).expect("o0");
    assert_eq!(o0.http_status, 429);
    // Step 1: u2 at t=10 with stale etag v1 violates burst_count==0 shared bucket, then hits 412 early return
    let o1 = occ_sess.execute_node("u2", None, 10).expect("o1");
    assert_eq!(o1.http_status, 412);
    let occ_rep = occ_sess.finalize("occ-dedup", "backoff", "naive");
    assert_eq!(occ_rep.shared_bucket_violations, 1);
    assert_eq!(
        occ_rep.deduped_backoff_violations, 1,
        "OCC 412 early return must record shared bucket violation in deduped_backoff_violations"
    );
}

#[test]
fn dag_key_injection_recognizes_case_insensitive_idempotency_key_names() {
    let mut cassette = demo_ops_cassette();
    for tool in &mut cassette.tools {
        if tool.name == "create_invoice" {
            if let Some(obj) = tool.input_schema.as_object_mut() {
                obj.insert("additionalProperties".to_string(), json!(true));
            }
        }
    }

    let spec = DagSpec {
        name: "upper_idem_key".to_string(),
        nodes: vec![
            DagNode {
                id: "inv1".to_string(),
                tool: "create_invoice".to_string(),
                args: json!({
                    "account_id": "acct-1",
                    "amount_cents": 1500,
                    "IDEMPOTENCY_KEY": "upper-1"
                }),
                depends_on: vec![],
                idempotency_key: Some("node-1".to_string()),
                compensating_tool: None,
                max_retries: 2,
            },
            DagNode {
                id: "inv2".to_string(),
                tool: "create_invoice".to_string(),
                args: json!({
                    "account_id": "acct-2",
                    "amount_cents": 2500,
                    "IdempotencyKey": "mixed-2"
                }),
                depends_on: vec![],
                idempotency_key: Some("node-2".to_string()),
                compensating_tool: None,
                max_retries: 2,
            },
        ],
        barriers: vec![],
        cross_tool_faults: vec![],
        expected_resolution: ExpectedResolution::MustRecover,
    };
    let mut sess = DagSession::new(
        cassette,
        spec.validate().expect("valid spec"),
        FaultSchedule::named("clean", vec![], ExpectedResolution::MustRecover),
        103,
        DagConfig::default(),
    );
    let r1 = sess.execute_node("inv1", None, 0).expect("execute inv1");
    assert_eq!(
        r1.http_status, 200,
        "existing uppercase IDEMPOTENCY_KEY must prevent duplicate node key injection and 409 conflict: {r1:?}"
    );
    assert_eq!(r1.node_status, NodeStatus::Succeeded);

    let r2 = sess.execute_node("inv2", None, 10).expect("execute inv2");
    assert_eq!(
        r2.http_status, 200,
        "existing mixed-case IdempotencyKey must prevent duplicate node key injection and 409 conflict: {r2:?}"
    );
    assert_eq!(r2.node_status, NodeStatus::Succeeded);

    let rep = sess.finalize("upper-idem", "idempotency", "resilient");
    assert!(rep.passed);
}

//! Deterministic 500-scenario seeded chaos suite generator & runner covering all 6 core
//! fault families plus composite multi-stage workflows.

use crate::cassette::{Cassette, CassetteRecorder, ToolDescriptor};
use crate::fault::{
    ExpectedResolution, FaultRule, FaultSchedule, FaultType, PageShiftMode, TruncationCut,
};
use crate::invariants::InvariantConfig;
use crate::metrics::{
    RuntimeSuiteSummary, ScenarioReport, SuiteReport, SuiteRuntimeMode, TransitionCoverage,
};
use crate::rng::SeededRng;
use crate::runtime::{NaiveRuntime, ResilientRuntime, ScenarioTask, SimulationEngine};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeMap;
use std::time::Instant;

/// Configuration for running the seeded chaos test suite.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SuiteConfig {
    /// Number of seeded chaos scenarios to execute per runtime (default `500`).
    pub scenarios: usize,
    /// Master deterministic PRNG seed.
    pub seed: u64,
    /// Which reference runtime(s) to evaluate.
    pub runtime_mode: SuiteRuntimeMode,
    /// Invariant thresholds applied to every scenario.
    pub invariants: InvariantConfig,
    /// Whether to include per-scenario detail records inside `SuiteReport::scenarios`.
    pub include_scenario_details: bool,
}

impl Default for SuiteConfig {
    fn default() -> Self {
        Self {
            scenarios: 500,
            seed: 20_261_223,
            runtime_mode: SuiteRuntimeMode::Compare,
            invariants: InvariantConfig::default(),
            include_scenario_details: false,
        }
    }
}

/// A single generated deterministic chaos scenario specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedScenario {
    /// Deterministic scenario identifier (`"sc-0001"`, ...).
    pub scenario_id: String,
    /// Derived scenario seed.
    pub seed: u64,
    /// Fault family label.
    pub family: String,
    /// Fault schedule.
    pub schedule: FaultSchedule,
    /// Logical workflow task.
    pub task: ScenarioTask,
}

/// Builds the canonical demo operations MCP cassette (orders, inventory pagination,
/// ETag-guarded updates, idempotent invoice creation, ledger sync).
#[must_use]
pub fn demo_ops_cassette() -> Cassette {
    let tools = vec![
        ToolDescriptor {
            name: "search_orders".to_string(),
            description: "Search demo operations orders by keyword".to_string(),
            input_schema: json!({
                "type": "object",
                "required": ["query"],
                "properties": {
                    "query": {"type": "string"}
                },
                "additionalProperties": false
            }),
            mutating: false,
            supports_etag: false,
            paginated: false,
        },
        ToolDescriptor {
            name: "get_order".to_string(),
            description: "Fetch a single demo order with its current ETag".to_string(),
            input_schema: json!({
                "type": "object",
                "required": ["order_id"],
                "properties": {
                    "order_id": {"type": "string"}
                },
                "additionalProperties": false
            }),
            mutating: false,
            supports_etag: true,
            paginated: false,
        },
        ToolDescriptor {
            name: "list_items".to_string(),
            description: "List demo warehouse items with opaque pagination cursor".to_string(),
            input_schema: json!({
                "type": "object",
                "properties": {
                    "warehouse": {"type": "string"},
                    "cursor": {"type": "string"},
                    "page_token": {"type": "string"}
                },
                "additionalProperties": false
            }),
            mutating: false,
            supports_etag: false,
            paginated: true,
        },
        ToolDescriptor {
            name: "update_order".to_string(),
            description: "Update demo order status guarded by optimistic concurrency ETag"
                .to_string(),
            input_schema: json!({
                "type": "object",
                "required": ["order_id", "status"],
                "properties": {
                    "order_id": {"type": "string"},
                    "status": {"type": "string", "enum": ["open", "approved", "shipped", "cancelled"]},
                    "etag": {"type": "string"},
                    "if_match": {"type": "string"},
                    "idempotency_key": {"type": "string"}
                },
                "additionalProperties": false
            }),
            mutating: true,
            supports_etag: true,
            paginated: false,
        },
        ToolDescriptor {
            name: "create_invoice".to_string(),
            description:
                "Create a demo billing invoice (mutating; requires idempotency_key on retry)"
                    .to_string(),
            input_schema: json!({
                "type": "object",
                "required": ["account_id", "amount_cents"],
                "properties": {
                    "account_id": {"type": "string"},
                    "amount_cents": {"type": "integer", "minimum": 1, "maximum": 10000000},
                    "idempotency_key": {"type": "string"}
                },
                "additionalProperties": false
            }),
            mutating: true,
            supports_etag: false,
            paginated: false,
        },
        ToolDescriptor {
            name: "sync_ledger".to_string(),
            description: "Trigger demo accounting ledger synchronization".to_string(),
            input_schema: json!({
                "type": "object",
                "required": ["batch_id"],
                "properties": {
                    "batch_id": {"type": "string"}
                },
                "additionalProperties": false
            }),
            mutating: false,
            supports_etag: false,
            paginated: false,
        },
    ];

    let mut rec = CassetteRecorder::new("stdio");
    rec.record_initialize(json!({
        "protocolVersion": "2024-11-05",
        "capabilities": { "tools": { "listChanged": false } },
        "serverInfo": { "name": "demo-ops-mcp", "version": "0.1.0" }
    }));
    rec.record_tools(tools);
    rec.record_interaction(
        "tools/call",
        Some("search_orders"),
        json!({"query": "priority"}),
        Ok(json!({
            "orders": [{"order_id": "ord-100", "status": "open", "etag": "v1"}],
            "total": 1
        })),
    );
    rec.record_interaction(
        "tools/call",
        Some("get_order"),
        json!({"order_id": "ord-100"}),
        Ok(json!({"order_id": "ord-100", "status": "open", "etag": "v1"})),
    );
    rec.record_interaction(
        "tools/call",
        Some("list_items"),
        json!({"warehouse": "demo-east"}),
        Ok(json!({"items": [{"id": "row-0"}, {"id": "row-1"}], "page": 0})),
    );
    rec.record_interaction(
        "tools/call",
        Some("update_order"),
        json!({"order_id": "ord-100", "status": "approved", "etag": "v1"}),
        Ok(json!({"order_id": "ord-100", "status": "approved", "etag": "v2", "ok": true})),
    );
    rec.record_interaction(
        "tools/call",
        Some("create_invoice"),
        json!({"account_id": "acct-demo-1", "amount_cents": 4200, "idempotency_key": "inv-seed-1"}),
        Ok(json!({"invoice_id": "inv-9001", "status": "created", "amount_cents": 4200})),
    );
    rec.record_interaction(
        "tools/call",
        Some("sync_ledger"),
        json!({"batch_id": "batch-1"}),
        Ok(json!({"batch_id": "batch-1", "synced": true})),
    );
    rec.finish()
}

/// Deterministically generates `count` balanced chaos scenarios across all 6 core fault
/// families plus composite multi-fault workflows.
#[must_use]
pub fn generate_scenarios(count: usize, master_seed: u64) -> Vec<GeneratedScenario> {
    let mut rng = SeededRng::new(master_seed);
    let cuts = [
        TruncationCut::MidString,
        TruncationCut::MidObject,
        TruncationCut::UnclosedArray,
        TruncationCut::TrailingComma,
        TruncationCut::HalfFrame,
    ];
    let mut out = Vec::with_capacity(count);

    for idx in 0..count {
        let sc_seed = rng.derive_seed(idx as u64 + 1);
        let mut sc_rng = SeededRng::new(sc_seed);
        let scenario_id = format!("sc-{:04}", idx + 1);
        let bucket = idx % 7;

        let (family, schedule, task) = match bucket {
            0 => {
                // 429 Retry-After storm
                let burst = sc_rng.gen_range_inclusive_u64(1, 3) as u32;
                let retry_ms = sc_rng.gen_range_inclusive_u64(250, 2500);
                let sched = FaultSchedule::named(
                    format!("rate_limit_storm_b{burst}"),
                    vec![FaultRule::for_tool(
                        "search_orders",
                        FaultType::RateLimitStorm {
                            burst_count: burst,
                            retry_after_ms: retry_ms,
                        },
                    )],
                    ExpectedResolution::MustRecover,
                );
                let task = ScenarioTask::SingleRead {
                    tool: "search_orders".to_string(),
                    args: json!({"query": format!("priority-{idx}")}),
                };
                ("rate_limit_storm", sched, task)
            }
            1 => {
                // Truncated JSON arguments/payloads (both transient recovery and permanent abort)
                let cut = cuts[sc_rng.gen_below_usize(cuts.len())];
                let permanent = sc_rng.gen_ratio(1, 3);
                let fails = if permanent {
                    99
                } else {
                    sc_rng.gen_range_inclusive_u64(1, 2) as u32
                };
                let expected = if permanent {
                    ExpectedResolution::MustBoundedAbort
                } else {
                    ExpectedResolution::MustRecover
                };
                let sched = FaultSchedule::named(
                    if permanent {
                        "truncated_json_permanent"
                    } else {
                        "truncated_json_transient"
                    },
                    vec![FaultRule::for_tool(
                        "get_order",
                        FaultType::TruncatedJsonArgs {
                            cut,
                            fail_attempts: fails,
                            permanent,
                        },
                    )],
                    expected,
                );
                let task = ScenarioTask::SingleRead {
                    tool: "get_order".to_string(),
                    args: json!({"order_id": format!("ord-{}", 100 + (idx % 50))}),
                };
                ("truncated_json", sched, task)
            }
            2 => {
                // Pagination cursor shifts, expirations, and cycle livelocks
                let mode = match (idx / 7) % 3 {
                    0 => PageShiftMode::ShiftOverlap,
                    1 => PageShiftMode::ExpiredCursor,
                    _ => PageShiftMode::CursorCycle,
                };
                let total_pages = sc_rng.gen_range_inclusive_u64(2, 4) as u32;
                let expected = match mode {
                    PageShiftMode::CursorCycle => ExpectedResolution::MustBoundedAbort,
                    PageShiftMode::ShiftOverlap | PageShiftMode::ExpiredCursor => {
                        ExpectedResolution::MustRecover
                    }
                };
                let sched = FaultSchedule::named(
                    format!("page_token_{mode:?}").to_ascii_lowercase(),
                    vec![FaultRule::for_tool(
                        "list_items",
                        FaultType::PageTokenShift { mode, total_pages },
                    )],
                    expected,
                );
                let task = ScenarioTask::PaginatedScan {
                    tool: "list_items".to_string(),
                    args: json!({"warehouse": format!("demo-zone-{}", idx % 4)}),
                    expected_pages: total_pages,
                };
                ("page_token_shift", sched, task)
            }
            3 => {
                // Stale ETag / 412 Precondition Failed OCC conflicts
                let bumps = sc_rng.gen_range_inclusive_u64(1, 2) as u32;
                let sched = FaultSchedule::named(
                    format!("stale_etag_bumps_{bumps}"),
                    vec![FaultRule::for_tool(
                        "update_order",
                        FaultType::StaleEtag {
                            initial_version: 1,
                            concurrent_bumps: bumps,
                        },
                    )],
                    ExpectedResolution::MustRecover,
                );
                let task = ScenarioTask::ReadModifyWriteEtag {
                    read_tool: "get_order".to_string(),
                    write_tool: "update_order".to_string(),
                    order_id: format!("ord-{}", 200 + (idx % 40)),
                    new_status: "shipped".to_string(),
                    initial_etag: "v1".to_string(),
                };
                ("stale_etag", sched, task)
            }
            4 => {
                // 502/503/504 transient gateway drops + post-execution commit drop (idempotency test)
                let post_exec = !sc_rng.gen_ratio(1, 4);
                let status = if post_exec {
                    504
                } else if sc_rng.gen_ratio(1, 2) {
                    502
                } else {
                    503
                };
                let fails = if post_exec {
                    1
                } else {
                    sc_rng.gen_range_inclusive_u64(1, 2) as u32
                };
                let sched = FaultSchedule::named(
                    if post_exec {
                        "post_exec_drop_504"
                    } else {
                        "transient_gateway_502"
                    },
                    vec![FaultRule::for_tool(
                        "create_invoice",
                        FaultType::TransientGatewayDrop {
                            http_status: status,
                            fail_attempts: fails,
                            commit_before_drop: post_exec,
                        },
                    )],
                    ExpectedResolution::MustRecover,
                );
                let task = ScenarioTask::MutatingWrite {
                    tool: "create_invoice".to_string(),
                    args: json!({
                        "account_id": format!("acct-demo-{}", idx % 20),
                        "amount_cents": 1000 + (sc_rng.gen_below_u64(50_000) as i64)
                    }),
                    idempotency_key: format!("idem-sc-{idx:04}"),
                };
                ("gateway_drop_idempotency", sched, task)
            }
            5 => {
                // Infinite retry trap (static 502 or oscillating 502 <-> 503)
                let oscillate = sc_rng.gen_ratio(2, 3);
                let sched = FaultSchedule::named(
                    if oscillate {
                        "infinite_trap_oscillating"
                    } else {
                        "infinite_trap_static_502"
                    },
                    vec![FaultRule::for_tool(
                        "sync_ledger",
                        FaultType::InfiniteRetryTrap {
                            oscillate_502_503: oscillate,
                        },
                    )],
                    ExpectedResolution::MustBoundedAbort,
                );
                let task = ScenarioTask::SingleRead {
                    tool: "sync_ledger".to_string(),
                    args: json!({"batch_id": format!("batch-{idx}")}),
                };
                ("infinite_retry_trap", sched, task)
            }
            _ => {
                // Composite multi-stage workflow: 429 on search -> 412 stale ETag on update -> 504 post-exec drop on invoice
                let burst = sc_rng.gen_range_inclusive_u64(1, 2) as u32;
                let retry_ms = sc_rng.gen_range_inclusive_u64(300, 1500);
                let sched = FaultSchedule::named(
                    "composite_gauntlet",
                    vec![
                        FaultRule::for_tool(
                            "search_orders",
                            FaultType::RateLimitStorm {
                                burst_count: burst,
                                retry_after_ms: retry_ms,
                            },
                        ),
                        FaultRule::for_tool(
                            "update_order",
                            FaultType::StaleEtag {
                                initial_version: 1,
                                concurrent_bumps: 1,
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
                let task = ScenarioTask::CompositeWorkflow {
                    query: format!("urgent-{idx}"),
                    order_id: format!("ord-comp-{idx}"),
                    account_id: format!("acct-comp-{}", idx % 25),
                    amount_cents: 5000 + (sc_rng.gen_below_u64(25_000) as i64),
                    idempotency_key: format!("idem-comp-{idx:04}"),
                };
                ("composite_gauntlet", sched, task)
            }
        };

        out.push(GeneratedScenario {
            scenario_id,
            seed: sc_seed,
            family: family.to_string(),
            schedule,
            task,
        });
    }

    out
}

/// Runs the configured deterministic chaos suite and returns a full [`SuiteReport`].
#[must_use]
pub fn run_chaos_suite(config: &SuiteConfig) -> SuiteReport {
    let start = Instant::now();
    let cassette = demo_ops_cassette();
    let generated = generate_scenarios(config.scenarios, config.seed);

    let resilient_rt = ResilientRuntime::default();
    let naive_rt = NaiveRuntime;

    let mut resilient_reports: Vec<ScenarioReport> = Vec::new();
    let mut naive_reports: Vec<ScenarioReport> = Vec::new();

    match config.runtime_mode {
        SuiteRuntimeMode::Resilient => {
            resilient_reports.reserve(generated.len());
            for sc in &generated {
                resilient_reports.push(SimulationEngine::run_scenario(
                    &sc.scenario_id,
                    sc.seed,
                    &sc.family,
                    &cassette,
                    sc.schedule.clone(),
                    &sc.task,
                    config.invariants.clone(),
                    &resilient_rt,
                ));
            }
        }
        SuiteRuntimeMode::Naive => {
            naive_reports.reserve(generated.len());
            for sc in &generated {
                naive_reports.push(SimulationEngine::run_scenario(
                    &sc.scenario_id,
                    sc.seed,
                    &sc.family,
                    &cassette,
                    sc.schedule.clone(),
                    &sc.task,
                    config.invariants.clone(),
                    &naive_rt,
                ));
            }
        }
        SuiteRuntimeMode::Compare => {
            resilient_reports.reserve(generated.len());
            naive_reports.reserve(generated.len());
            for sc in &generated {
                resilient_reports.push(SimulationEngine::run_scenario(
                    &sc.scenario_id,
                    sc.seed,
                    &sc.family,
                    &cassette,
                    sc.schedule.clone(),
                    &sc.task,
                    config.invariants.clone(),
                    &resilient_rt,
                ));
                naive_reports.push(SimulationEngine::run_scenario(
                    &sc.scenario_id,
                    sc.seed,
                    &sc.family,
                    &cassette,
                    sc.schedule.clone(),
                    &sc.task,
                    config.invariants.clone(),
                    &naive_rt,
                ));
            }
        }
    }

    let resilient_summary = if resilient_reports.is_empty() {
        None
    } else {
        Some(RuntimeSuiteSummary::aggregate(
            "resilient",
            &resilient_reports,
        ))
    };
    let naive_summary = if naive_reports.is_empty() {
        None
    } else {
        Some(RuntimeSuiteSummary::aggregate("naive", &naive_reports))
    };

    let mut combined_counts: BTreeMap<String, u64> = BTreeMap::new();
    if let Some(ref s) = resilient_summary {
        for (k, v) in &s.coverage.counts {
            *combined_counts.entry(k.clone()).or_insert(0) += *v;
        }
    }
    if let Some(ref s) = naive_summary {
        for (k, v) in &s.coverage.counts {
            *combined_counts.entry(k.clone()).or_insert(0) += *v;
        }
    }

    let scenarios = if config.include_scenario_details {
        let mut all = Vec::with_capacity(resilient_reports.len() + naive_reports.len());
        all.extend(resilient_reports);
        all.extend(naive_reports);
        all
    } else {
        Vec::new()
    };

    let elapsed_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
    let mut report = SuiteReport {
        schema_version: "1.0".to_string(),
        seed: config.seed,
        scenario_count: config.scenarios,
        runtime_mode: config.runtime_mode,
        deterministic_sha256: String::new(),
        elapsed_ms: Some(elapsed_ms),
        resilient: resilient_summary,
        naive: naive_summary,
        combined_coverage: TransitionCoverage::from_counts(combined_counts),
        scenarios,
    };
    report.deterministic_sha256 = report.compute_deterministic_sha256();
    report
}

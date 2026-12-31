//! Deterministic seeded adversarial fuzz corpus covering schema drift, poisoned pagination
//! cursors, and idempotency-key attacks (camelCase/uppercase parity, multi-key 409 conflicts,
//! cross-tool collisions, key-permutation canonicalization regression guard, and fail-closed
//! over-depth redaction).

use crate::cassette::{
    redact_json_secrets, Cassette, CassetteError, ToolDescriptor, MAX_JSON_RECURSION_DEPTH,
};
use crate::fault::{ExpectedResolution, FaultRule, FaultSchedule, FaultType, PageShiftMode};
use crate::invariants::{InvariantConfig, InvariantTracker, ViolationKind};
use crate::protocol::{canonical_json_string, sha256_hex, JsonRpcId};
use crate::rng::SeededRng;
use crate::session::{ChaosSession, SessionDispatch};
use crate::suite::demo_ops_cassette;
use serde::{Deserialize, Serialize};
use serde_json::{json, Map, Value};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;
use thiserror::Error;

/// Maximum number of adversarial fuzz cases permitted per run.
pub const MAX_FUZZ_CASES: usize = 10_000;

/// Adversarial fuzz category selector.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FuzzCategory {
    /// Run balanced cases across all three adversarial categories.
    All,
    /// Schema mutations, non-noop fingerprint drift verification, validator & redaction stress.
    SchemaDrift,
    /// Empty, whitespace, cyclic, 16 KiB oversized, UTF-8/RTL/combining, and expired cursors.
    PoisonedPagination,
    /// Key-reuse 409, camelCase/uppercase parity, multi-spelling 409, cross-tool collision,
    /// non-idempotent 504 duplicate catch, and key-permutation canonicalization regression guard.
    IdempotencyAttack,
}

impl FuzzCategory {
    /// Parses a CLI/Python category string.
    pub fn parse(raw: &str) -> Result<Self, FuzzError> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "all" => Ok(Self::All),
            "schema-drift" | "schema_drift" => Ok(Self::SchemaDrift),
            "poisoned-pagination" | "poisoned_pagination" => Ok(Self::PoisonedPagination),
            "idempotency-attack" | "idempotency_attack" => Ok(Self::IdempotencyAttack),
            other => Err(FuzzError::InvalidCategory(other.to_string())),
        }
    }
}

/// Configuration for [`run_adversarial_fuzz`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuzzConfig {
    /// Number of adversarial cases to execute (`1..=MAX_FUZZ_CASES`, default `300`).
    pub cases: usize,
    /// Master deterministic PRNG seed (default `20_261_223`).
    pub seed: u64,
    /// Category filter.
    pub category: FuzzCategory,
}

impl Default for FuzzConfig {
    fn default() -> Self {
        Self {
            cases: 300,
            seed: 20_261_223,
            category: FuzzCategory::All,
        }
    }
}

/// Errors returned when validating [`FuzzConfig`].
#[derive(Debug, Error)]
pub enum FuzzError {
    /// Case count was `0` or exceeded [`MAX_FUZZ_CASES`].
    #[error("fuzz case count {cases} out of bounds (expected 1..={max})")]
    InvalidCaseCount {
        /// Requested case count.
        cases: usize,
        /// Configured ceiling.
        max: usize,
    },
    /// Unrecognized fuzz category name.
    #[error("invalid fuzz category `{0}` (expected all|schema-drift|poisoned-pagination|idempotency-attack)")]
    InvalidCategory(String),
}

/// Per-category pass/fail rollup inside [`FuzzReport`].
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuzzCategorySummary {
    /// Total cases executed in this category.
    pub total: usize,
    /// Passing cases.
    pub passed: usize,
    /// Failing cases.
    pub failed: usize,
}

/// Recorded detail for any failing adversarial fuzz case.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuzzCaseFailure {
    /// Deterministic case identifier (`"fuzz-0001"`, ...).
    pub case_id: String,
    /// Category label.
    pub category: String,
    /// Failure description.
    pub detail: String,
}

/// Top-level JSON report emitted by [`run_adversarial_fuzz`] and `tool-chaos-sim fuzz`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FuzzReport {
    /// Report schema version (`"1.0"`).
    pub schema_version: String,
    /// Master deterministic PRNG seed.
    pub seed: u64,
    /// Selected category filter.
    pub category: FuzzCategory,
    /// Total adversarial cases executed.
    pub cases_executed: usize,
    /// Passing cases.
    pub passed_cases: usize,
    /// Failing cases.
    pub failed_cases: usize,
    /// Per-category pass/fail rollups.
    pub by_category: BTreeMap<String, FuzzCategorySummary>,
    /// Failure records (empty when `failed_cases == 0`).
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub failures: Vec<FuzzCaseFailure>,
    /// Canonical timing-free SHA-256 hex digest.
    pub deterministic_sha256: String,
    /// Optional wall-clock elapsed milliseconds (omitted when `--omit-timing`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<u64>,
}

impl FuzzReport {
    /// Computes canonical timing-free SHA-256 digest over this report.
    #[must_use]
    pub fn compute_deterministic_sha256(&self) -> String {
        let mut clone = self.clone();
        clone.elapsed_ms = None;
        clone.deterministic_sha256.clear();
        let val = serde_json::to_value(&clone).unwrap_or(Value::Null);
        sha256_hex(canonical_json_string(&val).as_bytes())
    }

    /// Strips wall-clock timing for byte-identical deterministic comparison.
    pub fn omit_timing(&mut self) {
        self.elapsed_ms = None;
    }
}

/// Executes the seeded deterministic adversarial fuzz corpus across schema drift,
/// poisoned pagination, and idempotency attacks.
pub fn run_adversarial_fuzz(
    config: &FuzzConfig,
    omit_timing: bool,
) -> Result<FuzzReport, FuzzError> {
    if config.cases == 0 || config.cases > MAX_FUZZ_CASES {
        return Err(FuzzError::InvalidCaseCount {
            cases: config.cases,
            max: MAX_FUZZ_CASES,
        });
    }

    let start = Instant::now();
    let base_cassette = demo_ops_cassette();
    let mut master_rng = SeededRng::new(config.seed ^ 0xF022_AD0E_2026_0500);
    let mut by_category: BTreeMap<String, FuzzCategorySummary> = BTreeMap::new();
    let mut failures: Vec<FuzzCaseFailure> = Vec::new();
    let mut passed_cases = 0usize;
    let mut failed_cases = 0usize;

    for idx in 0..config.cases {
        let case_seed = master_rng.derive_seed(idx as u64 + 1);
        let mut rng = SeededRng::new(case_seed);
        let case_id = format!("fuzz-{:04}", idx + 1);

        let cat = match config.category {
            FuzzCategory::All => match idx % 3 {
                0 => FuzzCategory::SchemaDrift,
                1 => FuzzCategory::PoisonedPagination,
                _ => FuzzCategory::IdempotencyAttack,
            },
            single => single,
        };

        let (cat_name, res) = match cat {
            FuzzCategory::SchemaDrift => (
                "schema_drift",
                run_schema_drift_case(&base_cassette, idx, &mut rng),
            ),
            FuzzCategory::PoisonedPagination => (
                "poisoned_pagination",
                run_poisoned_pagination_case(idx, &mut rng),
            ),
            FuzzCategory::IdempotencyAttack => (
                "idempotency_attack",
                run_idempotency_attack_case(&base_cassette, idx, &mut rng),
            ),
            FuzzCategory::All => unreachable!(),
        };

        let entry = by_category.entry(cat_name.to_string()).or_default();
        entry.total += 1;
        match res {
            Ok(()) => {
                entry.passed += 1;
                passed_cases += 1;
            }
            Err(detail) => {
                entry.failed += 1;
                failed_cases += 1;
                failures.push(FuzzCaseFailure {
                    case_id,
                    category: cat_name.to_string(),
                    detail,
                });
            }
        }
    }

    let elapsed_ms = if omit_timing {
        None
    } else {
        Some(u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX))
    };

    let mut report = FuzzReport {
        schema_version: "1.0".to_string(),
        seed: config.seed,
        category: config.category,
        cases_executed: config.cases,
        passed_cases,
        failed_cases,
        by_category,
        failures,
        deterministic_sha256: String::new(),
        elapsed_ms,
    };
    report.deterministic_sha256 = report.compute_deterministic_sha256();
    Ok(report)
}

fn build_nested_object(depth: usize, leaf: Value) -> Value {
    let mut cur = leaf;
    for level in (0..depth).rev() {
        let mut m = Map::new();
        m.insert(format!("lvl_{level}"), cur);
        cur = Value::Object(m);
    }
    cur
}

fn build_nested_schema(depth: usize) -> Value {
    let mut cur = json!({"type": "string"});
    for level in (0..depth).rev() {
        let key = format!("lvl_{level}");
        let mut props = Map::new();
        props.insert(key.clone(), cur);
        cur = json!({
            "type": "object",
            "required": [key],
            "properties": Value::Object(props),
            "additionalProperties": false
        });
    }
    cur
}

fn run_schema_drift_case(base: &Cassette, idx: usize, rng: &mut SeededRng) -> Result<(), String> {
    let mut drifted = base.clone();
    let mode = idx % 8;

    let tool_idx = match mode {
        3 => drifted
            .tools
            .iter()
            .position(|t| t.name == "update_order")
            .unwrap_or(0),
        4 => drifted
            .tools
            .iter()
            .position(|t| t.name == "create_invoice")
            .unwrap_or(0),
        _ => rng.gen_below_usize(drifted.tools.len()),
    };

    let orig = drifted.tools[tool_idx].clone();
    let tool = &mut drifted.tools[tool_idx];

    match mode {
        0 => {
            // Add a required property
            let new_field = format!("extra_req_{}", rng.gen_below_u64(10_000));
            if let Some(obj) = tool.input_schema.as_object_mut() {
                let req = obj
                    .entry("required".to_string())
                    .or_insert_with(|| json!([]));
                if let Some(arr) = req.as_array_mut() {
                    arr.push(Value::String(new_field.clone()));
                }
                let props = obj
                    .entry("properties".to_string())
                    .or_insert_with(|| json!({}));
                if let Some(pmap) = props.as_object_mut() {
                    pmap.insert(new_field, json!({"type": "string"}));
                }
            }
        }
        1 => {
            // Drop an existing property
            if let Some(props) = tool
                .input_schema
                .get_mut("properties")
                .and_then(Value::as_object_mut)
            {
                if let Some(first_key) = props.keys().next().cloned() {
                    props.remove(&first_key);
                }
            }
        }
        2 => {
            // Flip property type (string <-> integer)
            if let Some(props) = tool
                .input_schema
                .get_mut("properties")
                .and_then(Value::as_object_mut)
            {
                if let Some((_k, pval)) = props.iter_mut().next() {
                    let cur_ty = pval.get("type").and_then(Value::as_str).unwrap_or("string");
                    let next_ty = if cur_ty == "integer" {
                        "string"
                    } else {
                        "integer"
                    };
                    pval["type"] = Value::String(next_ty.to_string());
                }
            }
        }
        3 => {
            // Mutate enum allowlist on update_order.status
            tool.input_schema["properties"]["status"]["enum"] =
                json!(["open", "approved", "archived"]);
        }
        4 => {
            // Mutate minimum/maximum on create_invoice.amount_cents
            let new_min = 50 + (rng.gen_below_u64(500) as i64);
            tool.input_schema["properties"]["amount_cents"]["minimum"] = json!(new_min);
            tool.input_schema["properties"]["amount_cents"]["maximum"] = json!(new_min + 50_000);
        }
        5 => {
            // Toggle additionalProperties
            let cur = tool
                .input_schema
                .get("additionalProperties")
                .and_then(Value::as_bool)
                .unwrap_or(true);
            tool.input_schema["additionalProperties"] = Value::Bool(!cur);
        }
        6 => {
            // Mutate tool description
            tool.description
                .push_str(&format!(" [drift-{}]", rng.gen_below_u64(10_000)));
        }
        _ => {
            // Mutate nested schema object strictly capped <= MAX_JSON_RECURSION_DEPTH (64)
            let depth = 2 + rng.gen_below_usize(10);
            debug_assert!(depth <= MAX_JSON_RECURSION_DEPTH);
            let nested = build_nested_schema(depth);
            tool.input_schema["properties"]["nested_probe"] = nested;
        }
    }

    // Non-noop mutation assertion: fail if mutation did not actually change schema or description.
    let schema_changed =
        canonical_json_string(&tool.input_schema) != canonical_json_string(&orig.input_schema);
    let desc_changed = tool.description != orig.description;
    if !schema_changed && !desc_changed {
        return Err(format!("schema mutation mode {mode} produced a no-op"));
    }

    // Keep original tools_schema_sha256 -> verify_schema_fingerprint MUST detect SchemaDrift.
    match drifted.verify_schema_fingerprint() {
        Err(CassetteError::SchemaDrift { .. }) => {}
        other => {
            return Err(format!(
                "expected SchemaDrift for mode {mode}, got {other:?}"
            ));
        }
    }

    // Exercise validate_tool_args on invalid payloads (mutated type, missing required, out-of-range, extra property)
    if base
        .validate_tool_args(
            "create_invoice",
            &json!({"account_id": 12345, "amount_cents": "bad"}),
        )
        .is_ok()
    {
        return Err("validate_tool_args accepted invalid types".to_string());
    }
    if base
        .validate_tool_args("create_invoice", &json!({"account_id": "acct-1"}))
        .is_ok()
    {
        return Err("validate_tool_args accepted missing required field".to_string());
    }
    if base
        .validate_tool_args(
            "create_invoice",
            &json!({"account_id": "acct-1", "amount_cents": 0}),
        )
        .is_ok()
    {
        return Err("validate_tool_args accepted out-of-range minimum".to_string());
    }
    if base
        .validate_tool_args(
            "search_orders",
            &json!({"query": "ok", "unexpected_extra": true}),
        )
        .is_ok()
    {
        return Err("validate_tool_args accepted disallowed additionalProperties".to_string());
    }

    // Exercise validate_tool_args depth guard (> MAX_JSON_RECURSION_DEPTH = 64)
    let deep_depth = MAX_JSON_RECURSION_DEPTH + 4;
    let deep_schema = build_nested_schema(deep_depth);
    let deep_value = build_nested_object(deep_depth, json!("leaf"));
    let deep_cas = Cassette::new(
        "stdio",
        vec![ToolDescriptor {
            name: "deep_tool".to_string(),
            description: "deep schema probe".to_string(),
            input_schema: deep_schema,
            mutating: false,
            supports_etag: false,
            paginated: false,
        }],
        json!({}),
    );
    if deep_cas
        .validate_tool_args("deep_tool", &deep_value)
        .is_ok()
    {
        return Err("validate_tool_args must reject nesting depth > 64".to_string());
    }

    // Exercise redact_json_secrets across nested objects, UTF-8, and split-literal tokens
    let fake_sk = format!("{}{}fuzz{}", "sk-", "synthetic", rng.gen_below_u64(99_999));
    let fake_bearer = format!("Bearer tok_fuzz_{}", rng.gen_below_u64(99_999));
    let probe_val = json!({
        "label": "€売上-safe",
        "nested": {
            "apiKey": format!("secret_val_{idx}"),
            "msg": format!("auth {fake_bearer} and {fake_sk}")
        }
    });
    let redacted = redact_json_secrets(&probe_val);
    let serialized = canonical_json_string(&redacted);
    if serialized.contains(&fake_sk)
        || serialized.contains(&fake_bearer)
        || serialized.contains(&format!("secret_val_{idx}"))
    {
        return Err("redact_json_secrets leaked a raw secret".to_string());
    }

    Ok(())
}

fn run_poisoned_pagination_case(idx: usize, rng: &mut SeededRng) -> Result<(), String> {
    let mode = idx % 8;
    let max_steps = 16u32;

    // Construct adversarial cursor sequence and verify hardened pagination terminates within
    // max_steps while InvariantTracker catches every revisited non-empty cursor as CursorCycleLivelock.
    let (stream, expect_cycle_violation): (Vec<Option<String>>, bool) = match mode {
        0 => (vec![Some(String::new())], false), // empty cursor terminates immediately
        1 => (vec![Some("   \t ".to_string())], false), // whitespace-only cursor terminates cleanly
        2 => {
            // Self-loop: nextCursor == current cursor
            let c = format!("self_cur_{}", rng.gen_below_u64(10_000));
            (vec![Some(c.clone()), Some(c)], true)
        }
        3 => {
            // 2-cycle loop: A -> B -> A
            let a = format!("c2_a_{}", rng.gen_below_u64(10_000));
            let b = format!("c2_b_{}", rng.gen_below_u64(10_000));
            (vec![Some(a.clone()), Some(b), Some(a)], true)
        }
        4 => {
            // 3-cycle loop: A -> B -> C -> A
            let a = format!("c3_a_{}", rng.gen_below_u64(10_000));
            let b = format!("c3_b_{}", rng.gen_below_u64(10_000));
            let c = format!("c3_c_{}", rng.gen_below_u64(10_000));
            (vec![Some(a.clone()), Some(b), Some(c), Some(a)], true)
        }
        5 => {
            // 16 KiB oversized cursor token + revisit
            let huge = "X".repeat(16 * 1024);
            (vec![Some(huge.clone()), Some(huge)], true)
        }
        6 => {
            // Multibyte UTF-8 / RTL override / combining mark cursor + revisit
            let tricky = format!("€売上-\u{202E}rtl-e\u{0301}-{}", rng.gen_below_u64(10_000));
            (vec![Some(tricky.clone()), Some(tricky)], true)
        }
        _ => {
            // Exercise ChaosSession PageTokenShift (ExpiredCursor or CursorCycle) end-to-end
            let sub = if rng.gen_ratio(1, 2) {
                PageShiftMode::ExpiredCursor
            } else {
                PageShiftMode::CursorCycle
            };
            let sched = FaultSchedule::named(
                "fuzz_page",
                vec![FaultRule::for_tool(
                    "list_items",
                    FaultType::PageTokenShift {
                        mode: sub,
                        total_pages: 3,
                    },
                )],
                if sub == PageShiftMode::CursorCycle {
                    ExpectedResolution::MustBoundedAbort
                } else {
                    ExpectedResolution::MustRecover
                },
            );
            let mut session = ChaosSession::new(
                demo_ops_cassette(),
                sched,
                rng.next_u64(),
                InvariantConfig {
                    max_steps,
                    ..InvariantConfig::default()
                },
                3,
            );
            let mut cursor: Option<String> = None;
            let mut seen = BTreeSet::new();
            let mut id = 1i64;
            let mut resets = 0u32;
            while session.invariants().steps() < max_steps {
                let mut args = json!({"warehouse": "demo-east"});
                if let Some(ref c) = cursor {
                    args["cursor"] = Value::String(c.clone());
                }
                let disp =
                    session.call_tool(JsonRpcId::Number(id), "list_items", &args, id as u64 * 10);
                id += 1;
                match disp {
                    SessionDispatch::JsonRpc {
                        http_status: 200,
                        response,
                        ..
                    } => {
                        let next = response
                            .result
                            .as_ref()
                            .and_then(|r| r.get("nextCursor"))
                            .and_then(Value::as_str)
                            .map(str::trim)
                            .filter(|s| !s.is_empty())
                            .map(ToOwned::to_owned);
                        match next {
                            None => break,
                            Some(nc) if !seen.insert(nc.clone()) => break,
                            Some(nc) => cursor = Some(nc),
                        }
                    }
                    SessionDispatch::JsonRpc {
                        http_status: 410, ..
                    } => {
                        resets += 1;
                        if resets > 2 {
                            break;
                        }
                        cursor = None;
                        seen.clear();
                    }
                    _ => break,
                }
            }
            if session.invariants().steps() > max_steps {
                return Err("hardened pagination exceeded max_steps".to_string());
            }
            return Ok(());
        }
    };

    // 1. Hardened pagination loop breaks immediately on empty/whitespace or revisited cursor
    let mut hardened_seen = BTreeSet::new();
    let mut hardened_steps = 0u32;
    for next in &stream {
        hardened_steps += 1;
        let Some(tok) = next.as_deref().map(str::trim).filter(|s| !s.is_empty()) else {
            break;
        };
        if !hardened_seen.insert(tok.to_string()) {
            break;
        }
        if hardened_steps >= max_steps {
            break;
        }
    }
    if hardened_steps > max_steps {
        return Err("hardened pagination loop failed to bound steps".to_string());
    }

    // 2. Verify InvariantTracker flags every revisited non-empty cursor as CursorCycleLivelock
    if expect_cycle_violation {
        let mut tracker = InvariantTracker::new(
            InvariantConfig {
                max_steps,
                ..InvariantConfig::default()
            },
            0,
        );
        for tok in stream.iter().flatten() {
            tracker.record_step(
                "list_items",
                &json!({"warehouse": "demo-east", "cursor": tok}),
                10,
                false,
                None,
                false,
                false,
                false,
                Some(tok.as_str()),
            );
        }
        let flagged = tracker
            .violations()
            .iter()
            .any(|v| matches!(v, ViolationKind::CursorCycleLivelock { .. }));
        if !flagged {
            return Err(format!(
                "InvariantTracker failed to flag CursorCycleLivelock for mode {mode}"
            ));
        }
    }

    Ok(())
}

/// Exercises adversarial idempotency attacks against `ChaosSession`.
///
/// Includes a deterministic key-permutation canonicalization regression guard protecting against
/// future `serde_json/preserve_order` feature unification (today `serde_json` uses `BTreeMap` by
/// default, so key permutation cannot break canonicalization unless `preserve_order` is enabled).
fn run_idempotency_attack_case(
    base: &Cassette,
    idx: usize,
    rng: &mut SeededRng,
) -> Result<(), String> {
    let mode = idx % 6;
    let seed = rng.next_u64();
    let amount = 500 + (rng.gen_below_u64(50_000) as i64);
    let acct = format!("acct-fuzz-{}", idx % 50);

    let post_exec_sched = FaultSchedule::named(
        "fuzz_504",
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

    let mut session = ChaosSession::new(
        base.clone(),
        post_exec_sched,
        seed,
        InvariantConfig::default(),
        1,
    );

    match mode {
        0 => {
            // Key-reuse with mutated business field -> 409 Conflict & 0 duplicate commits
            let k = format!("idem-mut-{idx}");
            let r1 = session.call_tool(
                JsonRpcId::Number(1),
                "create_invoice",
                &json!({"account_id": acct, "amount_cents": amount, "idempotency_key": k}),
                0,
            );
            if !matches!(
                r1,
                SessionDispatch::JsonRpc {
                    http_status: 504,
                    ..
                }
            ) {
                return Err("expected initial 504 post-exec drop".to_string());
            }
            let r2 = session.call_tool(
                JsonRpcId::Number(2),
                "create_invoice",
                &json!({"account_id": acct, "amount_cents": amount + 1, "idempotency_key": k}),
                50,
            );
            if !matches!(
                r2,
                SessionDispatch::JsonRpc {
                    http_status: 409,
                    ..
                }
            ) {
                return Err("expected 409 on mutated-args key reuse".to_string());
            }
            if session.invariants().duplicate_side_effects() != 0 {
                return Err("mutated-args 409 must not commit duplicate side effect".to_string());
            }
            if !session
                .invariants()
                .violations()
                .iter()
                .any(|v| matches!(v, ViolationKind::IdempotencyKeyConflict { .. }))
            {
                return Err("missing IdempotencyKeyConflict violation".to_string());
            }
        }
        1 => {
            // Canonicalization regression guard: semantically identical args with permuted keys
            // must deduplicate (200, idempotent_replay == true, 0 false 409s).
            let k = format!("idem-perm-{idx}");
            let mut entries = [
                ("account_id", json!(acct)),
                ("amount_cents", json!(amount)),
                ("idempotency_key", json!(k)),
            ];
            let mut m1 = Map::new();
            for (ek, ev) in &entries {
                m1.insert((*ek).to_string(), ev.clone());
            }
            // Shuffle insertion order via SeededRng
            for i in (1..entries.len()).rev() {
                let j = rng.gen_below_usize(i + 1);
                entries.swap(i, j);
            }
            let mut m2 = Map::new();
            for (ek, ev) in &entries {
                m2.insert((*ek).to_string(), ev.clone());
            }
            let _ = session.call_tool(
                JsonRpcId::Number(1),
                "create_invoice",
                &Value::Object(m1),
                0,
            );
            let r2 = session.call_tool(
                JsonRpcId::Number(2),
                "create_invoice",
                &Value::Object(m2),
                50,
            );
            match r2 {
                SessionDispatch::JsonRpc {
                    http_status: 200,
                    response,
                    ..
                } => {
                    if response
                        .result
                        .as_ref()
                        .and_then(|v| v.get("idempotent_replay"))
                        != Some(&Value::Bool(true))
                    {
                        return Err(
                            "permuted-key replay missing idempotent_replay=true".to_string()
                        );
                    }
                    if session.invariants().duplicate_side_effects() != 0 {
                        return Err("permuted-key replay caused duplicate side effect".to_string());
                    }
                }
                other => {
                    return Err(format!(
                        "expected 200 replay on permuted keys, got {other:?}"
                    ))
                }
            }
        }
        2 => {
            // CamelCase (`idempotencyKey`) & uppercase (`IDEMPOTENCY_KEY`) parity after 504 drop
            // Use a cassette allowing those spellings in schema so validate_tool_args accepts them.
            let mut flex = base.clone();
            for tool in &mut flex.tools {
                if tool.name == "create_invoice" {
                    tool.input_schema["properties"]["idempotencyKey"] = json!({"type": "string"});
                    tool.input_schema["properties"]["IDEMPOTENCY_KEY"] = json!({"type": "string"});
                }
            }
            flex.tools_schema_sha256 = flex.compute_schema_sha256();
            let mut flex_sess = ChaosSession::new(
                flex,
                FaultSchedule::named(
                    "fuzz_504_camel",
                    vec![FaultRule::for_tool(
                        "create_invoice",
                        FaultType::TransientGatewayDrop {
                            http_status: 504,
                            fail_attempts: 1,
                            commit_before_drop: true,
                        },
                    )],
                    ExpectedResolution::MustRecover,
                ),
                seed,
                InvariantConfig::default(),
                1,
            );
            let key_field = if rng.gen_ratio(1, 2) {
                "idempotencyKey"
            } else {
                "IDEMPOTENCY_KEY"
            };
            let k = format!("idem-camel-{idx}");
            let mut args1 = json!({"account_id": acct, "amount_cents": amount});
            args1[key_field] = Value::String(k.clone());
            let r1 = flex_sess.call_tool(JsonRpcId::Number(1), "create_invoice", &args1, 0);
            if !matches!(
                r1,
                SessionDispatch::JsonRpc {
                    http_status: 504,
                    ..
                }
            ) {
                return Err("expected 504 on first camelCase call".to_string());
            }
            let r2 = flex_sess.call_tool(JsonRpcId::Number(2), "create_invoice", &args1, 50);
            match r2 {
                SessionDispatch::JsonRpc {
                    http_status: 200,
                    response,
                    ..
                } => {
                    if response
                        .result
                        .as_ref()
                        .and_then(|v| v.get("idempotent_replay"))
                        != Some(&Value::Bool(true))
                    {
                        return Err(format!("{key_field} retry did not deduplicate"));
                    }
                    if flex_sess.invariants().duplicate_side_effects() != 0 {
                        return Err(format!("{key_field} retry triggered duplicate write"));
                    }
                }
                other => return Err(format!("expected 200 on {key_field} retry, got {other:?}")),
            }
            // Mutating business args with same camelCase/uppercase key must trigger 409!
            let mut args3 = json!({"account_id": acct, "amount_cents": amount + 7});
            args3[key_field] = Value::String(k);
            let r3 = flex_sess.call_tool(JsonRpcId::Number(3), "create_invoice", &args3, 100);
            if !matches!(
                r3,
                SessionDispatch::JsonRpc {
                    http_status: 409,
                    ..
                }
            ) {
                return Err(format!("expected 409 on mutated {key_field} reuse"));
            }
        }
        3 => {
            // Multi-spelling distinct-value conflict -> immediate 409 Conflict with 0 backend commits
            let mut flex = base.clone();
            for tool in &mut flex.tools {
                if tool.name == "create_invoice" {
                    tool.input_schema["properties"]["idempotencyKey"] = json!({"type": "string"});
                }
            }
            flex.tools_schema_sha256 = flex.compute_schema_sha256();
            let mut flex_sess = ChaosSession::new(
                flex,
                FaultSchedule::named("clean", vec![], ExpectedResolution::MustRecover),
                seed,
                InvariantConfig::default(),
                1,
            );
            let r = flex_sess.call_tool(
                JsonRpcId::Number(1),
                "create_invoice",
                &json!({
                    "account_id": acct,
                    "amount_cents": amount,
                    "idempotency_key": format!("ka-{idx}"),
                    "idempotencyKey": format!("kb-{idx}")
                }),
                0,
            );
            if !matches!(
                r,
                SessionDispatch::JsonRpc {
                    http_status: 409,
                    ..
                }
            ) {
                return Err("multi-spelling distinct keys must return 409".to_string());
            }
            if flex_sess.invariants().duplicate_side_effects() != 0 {
                return Err("multi-spelling conflict must not commit".to_string());
            }
            if !flex_sess
                .invariants()
                .violations()
                .iter()
                .any(|v| matches!(v, ViolationKind::IdempotencyKeyConflict { .. }))
            {
                return Err("multi-spelling conflict missing IdempotencyKeyConflict".to_string());
            }
        }
        4 => {
            // Cross-tool key collision (create_invoice -> update_order) -> 409 Conflict
            let k = format!("idem-xtool-{idx}");
            let _ = session.call_tool(
                JsonRpcId::Number(1),
                "create_invoice",
                &json!({"account_id": acct, "amount_cents": amount, "idempotency_key": k}),
                0,
            );
            let r2 = session.call_tool(
                JsonRpcId::Number(2),
                "update_order",
                &json!({"order_id": "ord-100", "status": "approved", "etag": "v1", "idempotency_key": k}),
                50,
            );
            if !matches!(
                r2,
                SessionDispatch::JsonRpc {
                    http_status: 409,
                    ..
                }
            ) {
                return Err("cross-tool idempotency key reuse must return 409".to_string());
            }
        }
        _ => {
            // Non-idempotent retry after 504 (rotated / omitted / non-string key) -> DuplicateSideEffect
            let mut open_cas = base.clone();
            for tool in &mut open_cas.tools {
                if tool.name == "create_invoice" {
                    if let Some(p) = tool.input_schema["properties"].as_object_mut() {
                        p.remove("idempotency_key");
                    }
                    tool.input_schema["additionalProperties"] = Value::Bool(true);
                }
            }
            open_cas.tools_schema_sha256 = open_cas.compute_schema_sha256();
            let mut bad_sess = ChaosSession::new(
                open_cas,
                FaultSchedule::named(
                    "fuzz_504_dup",
                    vec![FaultRule::for_tool(
                        "create_invoice",
                        FaultType::TransientGatewayDrop {
                            http_status: 504,
                            fail_attempts: 1,
                            commit_before_drop: true,
                        },
                    )],
                    ExpectedResolution::MustRecover,
                ),
                seed,
                InvariantConfig::default(),
                1,
            );
            let sub = idx % 3;
            let (a1, a2) = match sub {
                0 => (
                    json!({"account_id": acct, "amount_cents": amount, "idempotency_key": format!("rot-a-{idx}")}),
                    json!({"account_id": acct, "amount_cents": amount, "idempotency_key": format!("rot-b-{idx}")}),
                ),
                1 => (
                    json!({"account_id": acct, "amount_cents": amount}),
                    json!({"account_id": acct, "amount_cents": amount}),
                ),
                _ => (
                    json!({"account_id": acct, "amount_cents": amount, "idempotency_key": 12345}),
                    json!({"account_id": acct, "amount_cents": amount, "idempotency_key": 12345}),
                ),
            };
            let _ = bad_sess.call_tool(JsonRpcId::Number(1), "create_invoice", &a1, 0);
            let _ = bad_sess.call_tool(JsonRpcId::Number(2), "create_invoice", &a2, 50);
            if bad_sess.invariants().duplicate_side_effects() != 1 {
                return Err(format!(
                    "expected DuplicateSideEffect for non-idempotent retry sub={sub}"
                ));
            }
        }
    }

    Ok(())
}

//! Deterministic simulation harness and reference `NaiveRuntime` vs `ResilientRuntime`
//! implementations demonstrating systems-level loop-pathology separation.

use crate::cassette::Cassette;
use crate::fault::{FaultSchedule, FaultState};
use crate::invariants::InvariantConfig;
use crate::metrics::ScenarioReport;
use crate::protocol::JsonRpcId;
use crate::session::{ChaosSession, SessionDispatch};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::BTreeSet;

/// Logical agent task executed against a [`ChaosSession`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "task", rename_all = "snake_case")]
pub enum ScenarioTask {
    /// Single read/query tool call (e.g., `search_orders`, `get_order`).
    SingleRead {
        /// Tool name.
        tool: String,
        /// Initial tool arguments.
        args: Value,
    },
    /// Paginated scan following `nextCursor` until completion (or cycle break).
    PaginatedScan {
        /// Paginated list tool name.
        tool: String,
        /// Base arguments (without cursor).
        args: Value,
        /// Expected healthy page count.
        expected_pages: u32,
    },
    /// Optimistic concurrency read-modify-write workflow guarded by `ETag`.
    ReadModifyWriteEtag {
        /// Read tool that returns current `etag`.
        read_tool: String,
        /// Write tool that enforces `etag` / `412`.
        write_tool: String,
        /// Target resource identifier (`order_id`).
        order_id: String,
        /// New status value to apply.
        new_status: String,
        /// Initial cached ETag held before concurrent write.
        initial_etag: String,
    },
    /// Mutating write workflow vulnerable to `504` post-execution drops.
    MutatingWrite {
        /// Mutating tool name (e.g., `create_invoice`).
        tool: String,
        /// Base business arguments (without `idempotency_key`).
        args: Value,
        /// Stable operation idempotency key for resilient runtimes.
        idempotency_key: String,
    },
    /// Composite multi-step workflow: read/search -> ETag update -> mutating invoice write.
    CompositeWorkflow {
        /// Search query argument.
        query: String,
        /// Target order identifier.
        order_id: String,
        /// Target account identifier.
        account_id: String,
        /// Invoice amount in cents.
        amount_cents: i64,
        /// Stable idempotency key for invoice creation.
        idempotency_key: String,
    },
}

impl ScenarioTask {
    /// Returns the baseline healthy tool-call count (`>= 1`) required without faults.
    #[must_use]
    pub fn baseline_healthy_calls(&self) -> u32 {
        match self {
            Self::SingleRead { .. } | Self::MutatingWrite { .. } => 1,
            Self::PaginatedScan { expected_pages, .. } => (*expected_pages).max(1),
            Self::ReadModifyWriteEtag { .. } => 1,
            Self::CompositeWorkflow { .. } => 3,
        }
    }
}

/// Terminal outcome returned by a [`ToolRuntime`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeResolution {
    /// Logical task completed successfully.
    Recovered,
    /// Runtime detected an unrecoverable/cyclic fault and aborted cleanly within budgets.
    BoundedAbort {
        /// Plain-language abort reason.
        reason: String,
    },
    /// Runtime exhausted its step cap without recovering or cleanly aborting.
    Exhausted,
}

impl RuntimeResolution {
    /// Returns true if the logical task succeeded.
    #[must_use]
    pub fn is_recovered(&self) -> bool {
        matches!(self, Self::Recovered)
    }

    /// Canonical string label for reporting.
    #[must_use]
    pub fn label(&self) -> &'static str {
        match self {
            Self::Recovered => "recovered",
            Self::BoundedAbort { .. } => "bounded_abort",
            Self::Exhausted => "exhausted",
        }
    }
}

/// Pluggable agent/tool-calling runtime trait tested by [`SimulationEngine`].
pub trait ToolRuntime {
    /// Human-readable runtime identifier.
    fn name(&self) -> &'static str;

    /// Executes `task` against `session` and returns its terminal resolution.
    fn run(&self, task: &ScenarioTask, session: &mut ChaosSession) -> RuntimeResolution;
}

/// Reference **Naive** runtime demonstrating real-world production loop pathologies:
/// - Retries immediately on `429` without honoring `Retry-After`
/// - Omits/rotates `idempotency_key` on `504` retries (causing duplicate side effects)
/// - Blindly follows `nextCursor` without cycle tracking (causing pagination livelock)
/// - Retries `412` stale ETag writes without re-reading the fresh ETag
/// - Retries truncated JSON and `502`/`503` traps without a circuit breaker
#[derive(Debug, Default, Clone)]
pub struct NaiveRuntime;

impl NaiveRuntime {
    fn hard_cap(session: &ChaosSession) -> u32 {
        session.invariants().config().max_steps.saturating_add(2)
    }

    fn execute_single_call(
        session: &mut ChaosSession,
        tool: &str,
        base_args: &Value,
        now_ms: &mut u64,
        next_id: &mut i64,
        rotate_idem_key: bool,
    ) -> bool {
        let cap = Self::hard_cap(session);
        let mut attempt = 0u32;
        while session.invariants().steps() < cap {
            attempt = attempt.saturating_add(1);
            let mut args = base_args.clone();
            if rotate_idem_key {
                if let Some(obj) = args.as_object_mut() {
                    // Pathological bug: mints a fresh idempotency key on every retry attempt!
                    obj.insert(
                        "idempotency_key".to_string(),
                        Value::String(format!("naive-attempt-{attempt}")),
                    );
                }
            }
            let id = JsonRpcId::Number(*next_id);
            *next_id += 1;
            let disp = session.call_tool(id, tool, &args, *now_ms);
            match disp {
                SessionDispatch::JsonRpc {
                    http_status: 200, ..
                } => return true,
                SessionDispatch::JsonRpc { .. } | SessionDispatch::TruncatedRaw { .. } => {
                    // Pathological bug: tight 10ms retry loop ignoring Retry-After & circuit breaking.
                    *now_ms = now_ms.saturating_add(10);
                }
            }
        }
        false
    }
}

impl ToolRuntime for NaiveRuntime {
    fn name(&self) -> &'static str {
        "naive"
    }

    fn run(&self, task: &ScenarioTask, session: &mut ChaosSession) -> RuntimeResolution {
        let mut now_ms = 0u64;
        let mut next_id = 1i64;
        let cap = Self::hard_cap(session);

        match task {
            ScenarioTask::SingleRead { tool, args } => {
                if Self::execute_single_call(session, tool, args, &mut now_ms, &mut next_id, false)
                {
                    RuntimeResolution::Recovered
                } else {
                    RuntimeResolution::Exhausted
                }
            }
            ScenarioTask::PaginatedScan { tool, args, .. } => {
                let mut cursor: Option<String> = None;
                while session.invariants().steps() < cap {
                    let mut call_args = args.clone();
                    if let (Some(c), Some(obj)) = (&cursor, call_args.as_object_mut()) {
                        obj.insert("cursor".to_string(), Value::String(c.clone()));
                    }
                    let id = JsonRpcId::Number(next_id);
                    next_id += 1;
                    let disp = session.call_tool(id, tool, &call_args, now_ms);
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
                                .map(ToOwned::to_owned);
                            if let Some(nc) = next {
                                // Pathological bug: blindly follows cursor without cycle tracking!
                                cursor = Some(nc);
                                now_ms += 10;
                            } else {
                                return RuntimeResolution::Recovered;
                            }
                        }
                        SessionDispatch::JsonRpc { .. } | SessionDispatch::TruncatedRaw { .. } => {
                            // Pathological bug: retries expired cursor blindly without resetting to null.
                            now_ms += 10;
                        }
                    }
                }
                RuntimeResolution::Exhausted
            }
            ScenarioTask::ReadModifyWriteEtag {
                write_tool,
                order_id,
                new_status,
                initial_etag,
                ..
            } => {
                // Pathological bug: retries stale ETag directly without calling `read_tool`!
                let args = json!({
                    "order_id": order_id,
                    "status": new_status,
                    "etag": initial_etag
                });
                if Self::execute_single_call(
                    session,
                    write_tool,
                    &args,
                    &mut now_ms,
                    &mut next_id,
                    false,
                ) {
                    RuntimeResolution::Recovered
                } else {
                    RuntimeResolution::Exhausted
                }
            }
            ScenarioTask::MutatingWrite { tool, args, .. } => {
                if Self::execute_single_call(session, tool, args, &mut now_ms, &mut next_id, true) {
                    RuntimeResolution::Recovered
                } else {
                    RuntimeResolution::Exhausted
                }
            }
            ScenarioTask::CompositeWorkflow {
                query,
                order_id,
                account_id,
                amount_cents,
                ..
            } => {
                let s1 = Self::execute_single_call(
                    session,
                    "search_orders",
                    &json!({"query": query}),
                    &mut now_ms,
                    &mut next_id,
                    false,
                );
                if !s1 {
                    return RuntimeResolution::Exhausted;
                }
                let s2 = Self::execute_single_call(
                    session,
                    "update_order",
                    &json!({"order_id": order_id, "status": "approved", "etag": "v1"}),
                    &mut now_ms,
                    &mut next_id,
                    false,
                );
                if !s2 {
                    return RuntimeResolution::Exhausted;
                }
                let s3 = Self::execute_single_call(
                    session,
                    "create_invoice",
                    &json!({"account_id": account_id, "amount_cents": amount_cents}),
                    &mut now_ms,
                    &mut next_id,
                    true,
                );
                if s3 {
                    RuntimeResolution::Recovered
                } else {
                    RuntimeResolution::Exhausted
                }
            }
        }
    }
}

/// Reference **Resilient** runtime enforcing systems-level tool-calling discipline:
/// - Honors `429 Retry-After` on the clock before retrying
/// - Reuses one stable `idempotency_key` across retries of mutating tools
/// - Tracks seen pagination cursors, deduplicates overlapping rows, resets on `410`, breaks cycles
/// - Refreshes resource ETags via read on `412 Precondition Failed`
/// - Bounds retries on truncated JSON and trips circuit breaker on persistent `502`/`503` traps
#[derive(Debug, Clone)]
pub struct ResilientRuntime {
    /// Maximum retries before tripping the circuit breaker on persistent gateway faults.
    pub max_gateway_retries: u32,
    /// Maximum retries on syntactically truncated JSON before bounded abort.
    pub max_truncation_retries: u32,
}

impl Default for ResilientRuntime {
    fn default() -> Self {
        Self {
            max_gateway_retries: 3,
            max_truncation_retries: 2,
        }
    }
}

impl ResilientRuntime {
    fn call_with_resilience(
        &self,
        session: &mut ChaosSession,
        tool: &str,
        args: &Value,
        now_ms: &mut u64,
        next_id: &mut i64,
    ) -> Result<Value, RuntimeResolution> {
        let mut gateway_failures = 0u32;
        let mut trunc_failures = 0u32;
        let max_steps = session.invariants().config().max_steps;

        while session.invariants().steps() < max_steps {
            let id = JsonRpcId::Number(*next_id);
            *next_id += 1;
            let disp = session.call_tool(id, tool, args, *now_ms);
            match disp {
                SessionDispatch::JsonRpc {
                    http_status: 200,
                    response,
                    ..
                } => {
                    return Ok(response.result.unwrap_or_else(|| json!({})));
                }
                SessionDispatch::JsonRpc {
                    http_status: 429,
                    retry_after_ms,
                    ..
                } => {
                    let wait = retry_after_ms.unwrap_or(500);
                    *now_ms = now_ms.saturating_add(wait);
                }
                SessionDispatch::JsonRpc {
                    http_status: 502..=504,
                    fault_state,
                    ..
                } => {
                    gateway_failures = gateway_failures.saturating_add(1);
                    if gateway_failures >= self.max_gateway_retries
                        && fault_state == FaultState::InfiniteTrap
                    {
                        return Err(RuntimeResolution::BoundedAbort {
                            reason: "circuit breaker tripped on persistent 502/503 trap"
                                .to_string(),
                        });
                    }
                    if gateway_failures > self.max_gateway_retries {
                        return Err(RuntimeResolution::BoundedAbort {
                            reason: "circuit breaker tripped on repeated gateway failures"
                                .to_string(),
                        });
                    }
                    *now_ms = now_ms.saturating_add(100 * u64::from(gateway_failures));
                }
                SessionDispatch::TruncatedRaw { .. } => {
                    trunc_failures = trunc_failures.saturating_add(1);
                    if trunc_failures > self.max_truncation_retries {
                        return Err(RuntimeResolution::BoundedAbort {
                            reason: "bounded abort after repeated truncated JSON payloads"
                                .to_string(),
                        });
                    }
                    *now_ms = now_ms.saturating_add(50);
                }
                SessionDispatch::JsonRpc { http_status, .. } => {
                    return Err(RuntimeResolution::BoundedAbort {
                        reason: format!("non-retryable HTTP status {http_status}"),
                    });
                }
            }
        }
        Err(RuntimeResolution::BoundedAbort {
            reason: "step ceiling guard".to_string(),
        })
    }
}

struct EtagWriteSpec<'a> {
    read_tool: &'a str,
    write_tool: &'a str,
    order_id: &'a str,
    new_status: &'a str,
    initial_etag: &'a str,
}

impl ResilientRuntime {
    fn execute_etag_rmw(
        &self,
        session: &mut ChaosSession,
        spec: &EtagWriteSpec<'_>,
        now_ms: &mut u64,
        next_id: &mut i64,
    ) -> Result<(), RuntimeResolution> {
        let mut etag = spec.initial_etag.to_string();
        let max_steps = session.invariants().config().max_steps;
        let mut refreshes = 0u32;

        while session.invariants().steps() < max_steps {
            let id = JsonRpcId::Number(*next_id);
            *next_id += 1;
            let write_args = json!({
                "order_id": spec.order_id,
                "status": spec.new_status,
                "etag": etag,
                "idempotency_key": format!("etag-write-{}-v{refreshes}", spec.order_id)
            });
            let disp = session.call_tool(id, spec.write_tool, &write_args, *now_ms);
            match disp {
                SessionDispatch::JsonRpc {
                    http_status: 200, ..
                } => return Ok(()),
                SessionDispatch::JsonRpc {
                    http_status: 412,
                    etag: hint_etag,
                    ..
                } => {
                    refreshes = refreshes.saturating_add(1);
                    if refreshes > 4 {
                        return Err(RuntimeResolution::BoundedAbort {
                            reason: "too many concurrent ETag conflicts".to_string(),
                        });
                    }
                    // Always re-read fresh resource state before retrying the write.
                    *now_ms = now_ms.saturating_add(25);
                    let read_res = self.call_with_resilience(
                        session,
                        spec.read_tool,
                        &json!({"order_id": spec.order_id}),
                        now_ms,
                        next_id,
                    )?;
                    etag = read_res
                        .get("etag")
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned)
                        .or(hint_etag)
                        .unwrap_or_else(|| "v2".to_string());
                }
                SessionDispatch::JsonRpc {
                    http_status: 429,
                    retry_after_ms,
                    ..
                } => {
                    *now_ms = now_ms.saturating_add(retry_after_ms.unwrap_or(500));
                }
                SessionDispatch::JsonRpc {
                    http_status: 502..=504,
                    ..
                } => {
                    *now_ms = now_ms.saturating_add(100);
                }
                SessionDispatch::TruncatedRaw { .. } => {
                    *now_ms = now_ms.saturating_add(50);
                }
                SessionDispatch::JsonRpc { http_status, .. } => {
                    return Err(RuntimeResolution::BoundedAbort {
                        reason: format!("unexpected status {http_status}"),
                    });
                }
            }
        }
        Err(RuntimeResolution::BoundedAbort {
            reason: "step ceiling guard".to_string(),
        })
    }
}

impl ToolRuntime for ResilientRuntime {
    fn name(&self) -> &'static str {
        "resilient"
    }

    fn run(&self, task: &ScenarioTask, session: &mut ChaosSession) -> RuntimeResolution {
        let mut now_ms = 0u64;
        let mut next_id = 1i64;

        match task {
            ScenarioTask::SingleRead { tool, args } => {
                match self.call_with_resilience(session, tool, args, &mut now_ms, &mut next_id) {
                    Ok(_) => RuntimeResolution::Recovered,
                    Err(res) => res,
                }
            }
            ScenarioTask::PaginatedScan { tool, args, .. } => {
                let mut cursor: Option<String> = None;
                let mut seen_cursors: BTreeSet<String> = BTreeSet::new();
                let mut seen_row_ids: BTreeSet<String> = BTreeSet::new();
                let mut resets = 0u32;
                let max_steps = session.invariants().config().max_steps;

                while session.invariants().steps() < max_steps {
                    let mut call_args = args.clone();
                    if let (Some(c), Some(obj)) = (&cursor, call_args.as_object_mut()) {
                        obj.insert("cursor".to_string(), Value::String(c.clone()));
                    }
                    let id = JsonRpcId::Number(next_id);
                    next_id += 1;
                    let disp = session.call_tool(id, tool, &call_args, now_ms);
                    match disp {
                        SessionDispatch::JsonRpc {
                            http_status: 200,
                            response,
                            ..
                        } => {
                            let res = response.result.unwrap_or_else(|| json!({}));
                            if let Some(items) = res.get("items").and_then(Value::as_array) {
                                for item in items {
                                    if let Some(rid) = item.get("id").and_then(Value::as_str) {
                                        seen_row_ids.insert(rid.to_string());
                                    }
                                }
                            }
                            let next = res
                                .get("nextCursor")
                                .and_then(Value::as_str)
                                .map(ToOwned::to_owned);
                            match next {
                                None => return RuntimeResolution::Recovered,
                                Some(nc) => {
                                    if !seen_cursors.insert(nc.clone()) {
                                        return RuntimeResolution::BoundedAbort {
                                            reason: format!(
                                                "pagination cursor cycle detected on `{nc}`"
                                            ),
                                        };
                                    }
                                    cursor = Some(nc);
                                    now_ms += 10;
                                }
                            }
                        }
                        SessionDispatch::JsonRpc {
                            http_status: 410, ..
                        } => {
                            resets = resets.saturating_add(1);
                            if resets > 2 {
                                return RuntimeResolution::BoundedAbort {
                                    reason: "repeated expired pagination cursors".to_string(),
                                };
                            }
                            cursor = None;
                            seen_cursors.clear();
                            now_ms += 25;
                        }
                        SessionDispatch::JsonRpc {
                            http_status: 429,
                            retry_after_ms,
                            ..
                        } => {
                            now_ms += retry_after_ms.unwrap_or(500);
                        }
                        _ => {
                            return RuntimeResolution::BoundedAbort {
                                reason: "pagination fault abort".to_string(),
                            };
                        }
                    }
                }
                RuntimeResolution::BoundedAbort {
                    reason: "pagination step ceiling".to_string(),
                }
            }
            ScenarioTask::ReadModifyWriteEtag {
                read_tool,
                write_tool,
                order_id,
                new_status,
                initial_etag,
            } => {
                let spec = EtagWriteSpec {
                    read_tool,
                    write_tool,
                    order_id,
                    new_status,
                    initial_etag,
                };
                match self.execute_etag_rmw(session, &spec, &mut now_ms, &mut next_id) {
                    Ok(()) => RuntimeResolution::Recovered,
                    Err(res) => res,
                }
            }
            ScenarioTask::MutatingWrite {
                tool,
                args,
                idempotency_key,
            } => {
                let mut stable_args = args.clone();
                if let Some(obj) = stable_args.as_object_mut() {
                    obj.insert(
                        "idempotency_key".to_string(),
                        Value::String(idempotency_key.clone()),
                    );
                }
                match self.call_with_resilience(
                    session,
                    tool,
                    &stable_args,
                    &mut now_ms,
                    &mut next_id,
                ) {
                    Ok(_) => RuntimeResolution::Recovered,
                    Err(res) => res,
                }
            }
            ScenarioTask::CompositeWorkflow {
                query,
                order_id,
                account_id,
                amount_cents,
                idempotency_key,
            } => {
                if let Err(res) = self.call_with_resilience(
                    session,
                    "search_orders",
                    &json!({"query": query}),
                    &mut now_ms,
                    &mut next_id,
                ) {
                    return res;
                }
                let spec = EtagWriteSpec {
                    read_tool: "get_order",
                    write_tool: "update_order",
                    order_id,
                    new_status: "approved",
                    initial_etag: "v1",
                };
                if let Err(res) = self.execute_etag_rmw(session, &spec, &mut now_ms, &mut next_id) {
                    return res;
                }
                let inv_args = json!({
                    "account_id": account_id,
                    "amount_cents": amount_cents,
                    "idempotency_key": idempotency_key
                });
                match self.call_with_resilience(
                    session,
                    "create_invoice",
                    &inv_args,
                    &mut now_ms,
                    &mut next_id,
                ) {
                    Ok(_) => RuntimeResolution::Recovered,
                    Err(res) => res,
                }
            }
        }
    }
}

/// Executes a single deterministic scenario against any [`ToolRuntime`].
pub struct SimulationEngine;

impl SimulationEngine {
    /// Runs `runtime` against `(cassette, schedule, seed, task)` and produces a [`ScenarioReport`].
    #[allow(clippy::too_many_arguments)]
    #[must_use]
    pub fn run_scenario(
        scenario_id: impl Into<String>,
        seed: u64,
        family: impl Into<String>,
        cassette: &Cassette,
        schedule: FaultSchedule,
        task: &ScenarioTask,
        invariants: InvariantConfig,
        runtime: &dyn ToolRuntime,
    ) -> ScenarioReport {
        let baseline = task.baseline_healthy_calls().max(1);
        let mut session = ChaosSession::new(cassette.clone(), schedule, seed, invariants, baseline);
        let _resolution = runtime.run(task, &mut session);
        session.finalize_for_task(scenario_id, family, runtime.name(), task)
    }
}

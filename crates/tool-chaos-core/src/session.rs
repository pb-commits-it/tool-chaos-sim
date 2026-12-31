//! Unified `ChaosSession` combining `Cassette`, `FaultMachine`, `InvariantTracker`,
//! and step-transition telemetry. Shared by both in-process `SimulationEngine` and
//! live `stdio` / loopback HTTP+SSE interposing proxies.

use crate::cassette::{Cassette, ToolDescriptor};
use crate::fault::{
    extract_resource_id, FaultAction, FaultDecision, FaultMachine, FaultSchedule, FaultState,
    TruncationCut,
};
use crate::invariants::{IdempotencyCheck, InvariantConfig, InvariantTracker};
use crate::metrics::{
    RuntimeAction, ScenarioReport, SessionReport, StepOutcome, StepTransition, TransitionCoverage,
};
use crate::protocol::{
    estimate_json_tokens, estimate_tokens_from_bytes, JsonRpcError, JsonRpcId, JsonRpcRequest,
    JsonRpcResponse, McpErrorCode,
};
use crate::runtime::ScenarioTask;
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Transport-ready dispatch outcome emitted by [`ChaosSession::handle_request`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SessionDispatch {
    /// Structured JSON-RPC 2.0 response with HTTP equivalent status & optional headers.
    JsonRpc {
        /// HTTP status code (`200`, `400`, `409`, `410`, `412`, `429`, `502`, `503`, `504`).
        http_status: u16,
        /// Optional `Retry-After` milliseconds (for `429`).
        retry_after_ms: Option<u64>,
        /// Optional `ETag` header (for `412` / ETag reads).
        etag: Option<String>,
        /// JSON-RPC response payload.
        response: JsonRpcResponse,
        /// Fault state observed on this step.
        fault_state: FaultState,
    },
    /// Syntactically truncated raw payload (newline-terminated on stdio unless `eof_drop`).
    TruncatedRaw {
        /// HTTP status code (`200` with corrupted body or stream cut).
        http_status: u16,
        /// Syntactically invalid truncated JSON string.
        raw_payload: String,
        /// Structural cut applied.
        cut: TruncationCut,
        /// True when proxy should abruptly close stream without newline/body completion.
        eof_drop: bool,
    },
}

/// Pending state for a live `tools/call` approved to forward to an upstream MCP server.
#[derive(Debug, Clone)]
pub struct PendingLiveCall {
    id: JsonRpcId,
    tool_name: String,
    args: Value,
    req_tokens: u64,
    is_mutating: bool,
    supports_etag: bool,
    resource_id: String,
    is_etag_read_refresh: bool,
    decision: FaultDecision,
}

/// Two-phase live-proxy plan produced atomically by [`ChaosSession::begin_live_tool_call`].
#[derive(Debug, Clone)]
pub enum LiveCallPlan {
    /// Call was short-circuited (schema error, idempotent replay, `409 Conflict`, or pre-exec fault);
    /// upstream MUST NOT be invoked.
    ShortCircuit(SessionDispatch),
    /// Call must be forwarded to upstream once, then finalized via [`ChaosSession::complete_live_tool_call`].
    ForwardToUpstream(PendingLiveCall),
}

/// Stateful chaos session shared by in-process runtimes and live stdio/SSE proxies.
#[derive(Debug, Clone)]
pub struct ChaosSession {
    cassette: Cassette,
    fsm: FaultMachine,
    invariants: InvariantTracker,
    baseline_healthy_calls: u32,
    last_now_ms: u64,
    transitions: BTreeMap<String, u64>,
    last_fault_by_tool: BTreeMap<String, FaultState>,
    observed_fault_states: BTreeSet<FaultState>,
    succeeded_tools: BTreeSet<String>,
    completed_paginations: BTreeSet<String>,
    pending_etag_refresh: BTreeSet<String>,
    pending_cursor_reset: BTreeSet<String>,
    committed_dropped_tools: BTreeSet<String>,
    suppressed_ghost_responses: u32,
}

impl ChaosSession {
    /// Creates a new chaos session from a cassette, fault schedule, PRNG seed, and invariants.
    #[must_use]
    pub fn new(
        cassette: Cassette,
        schedule: FaultSchedule,
        seed: u64,
        invariant_config: InvariantConfig,
        baseline_healthy_calls: u32,
    ) -> Self {
        let schema_tokens = cassette.schema_overhead_tokens();
        let fsm = FaultMachine::new(schedule, seed);
        let invariants = InvariantTracker::new(invariant_config, schema_tokens);
        Self {
            cassette,
            fsm,
            invariants,
            baseline_healthy_calls: baseline_healthy_calls.max(1),
            last_now_ms: 0,
            transitions: BTreeMap::new(),
            last_fault_by_tool: BTreeMap::new(),
            observed_fault_states: BTreeSet::new(),
            succeeded_tools: BTreeSet::new(),
            completed_paginations: BTreeSet::new(),
            pending_etag_refresh: BTreeSet::new(),
            pending_cursor_reset: BTreeSet::new(),
            committed_dropped_tools: BTreeSet::new(),
            suppressed_ghost_responses: 0,
        }
    }

    /// Increments the count of late responses suppressed after an in-flight cancellation.
    pub fn record_suppressed_ghost_response(&mut self) {
        self.suppressed_ghost_responses = self.suppressed_ghost_responses.saturating_add(1);
    }

    /// Returns the total number of suppressed ghost responses observed in this session.
    #[must_use]
    pub fn suppressed_ghost_responses(&self) -> u32 {
        self.suppressed_ghost_responses
    }

    /// Returns a reference to the loaded cassette.
    #[must_use]
    pub fn cassette(&self) -> &Cassette {
        &self.cassette
    }

    /// Returns the PRNG seed for this session.
    #[must_use]
    pub fn seed(&self) -> u64 {
        self.fsm.seed()
    }

    /// Returns the schedule name for this session.
    #[must_use]
    pub fn schedule_name(&self) -> &str {
        &self.fsm.schedule().name
    }

    /// Returns a reference to the invariant tracker.
    #[must_use]
    pub fn invariants(&self) -> &InvariantTracker {
        &self.invariants
    }

    /// Returns the recorded step-transition frequency map.
    #[must_use]
    pub fn transitions(&self) -> &BTreeMap<String, u64> {
        &self.transitions
    }

    /// Refreshes recorded tool descriptors in-place during live proxy discovery without
    /// discarding FSM state, step counts, idempotency ledger, or invariant violations.
    pub fn update_tools(&mut self, tools: Vec<ToolDescriptor>) {
        let updated = Cassette::new(
            self.cassette.transport.clone(),
            tools,
            self.cassette.initialize_result.clone(),
        );
        self.cassette.tools = updated.tools;
        self.cassette.tools_schema_sha256 = updated.tools_schema_sha256;
    }

    /// Updates recorded `initialize` metadata in-place during live proxy discovery.
    pub fn update_initialize_result(&mut self, init_result: Value) {
        self.cassette.initialize_result = crate::cassette::redact_json_secrets(&init_result);
    }

    fn record_transition_internal(
        &mut self,
        fault_state: FaultState,
        action: RuntimeAction,
        outcome: StepOutcome,
    ) {
        let key = StepTransition::new(fault_state, action, outcome).key();
        *self.transitions.entry(key).or_insert(0) += 1;
    }

    fn monotonic_now(&mut self, requested_now_ms: u64) -> u64 {
        let effective = requested_now_ms.max(self.last_now_ms);
        self.last_now_ms = effective;
        effective
    }

    /// Handles a JSON-RPC 2.0 MCP request offline using the recorded cassette + fault FSM +
    /// invariant ledger at timestamp `now_ms`.
    pub fn handle_request(&mut self, req: &JsonRpcRequest, now_ms: u64) -> SessionDispatch {
        match req.method.as_str() {
            "initialize" => SessionDispatch::JsonRpc {
                http_status: 200,
                retry_after_ms: None,
                etag: None,
                response: JsonRpcResponse::success(
                    req.id.clone(),
                    self.cassette.initialize_result.clone(),
                ),
                fault_state: FaultState::Healthy,
            },
            "ping" => SessionDispatch::JsonRpc {
                http_status: 200,
                retry_after_ms: None,
                etag: None,
                response: JsonRpcResponse::success(req.id.clone(), json!({})),
                fault_state: FaultState::Healthy,
            },
            "tools/list" => SessionDispatch::JsonRpc {
                http_status: 200,
                retry_after_ms: None,
                etag: None,
                response: JsonRpcResponse::success(
                    req.id.clone(),
                    self.cassette.tools_list_result(),
                ),
                fault_state: FaultState::Healthy,
            },
            "tools/call" => self.handle_tool_call(req, now_ms),
            other => {
                let params = req.params.clone().unwrap_or_else(|| json!({}));
                if let Some(hit) = self.cassette.lookup_method(other, &params) {
                    let response = match (&hit.result, &hit.error) {
                        (Some(res), _) => JsonRpcResponse::success(req.id.clone(), res.clone()),
                        (_, Some(err)) => JsonRpcResponse::error(req.id.clone(), err.clone()),
                        _ => JsonRpcResponse::success(req.id.clone(), json!({})),
                    };
                    SessionDispatch::JsonRpc {
                        http_status: 200,
                        retry_after_ms: None,
                        etag: None,
                        response,
                        fault_state: FaultState::Healthy,
                    }
                } else {
                    SessionDispatch::JsonRpc {
                        http_status: 404,
                        retry_after_ms: None,
                        etag: None,
                        response: JsonRpcResponse::error(
                            req.id.clone(),
                            JsonRpcError::new(
                                McpErrorCode::METHOD_NOT_FOUND,
                                format!("method not found in cassette: {other}"),
                                None,
                            ),
                        ),
                        fault_state: FaultState::Healthy,
                    }
                }
            }
        }
    }

    /// Evaluates a direct offline `tools/call` invocation with `(tool_name, args, now_ms)`.
    pub fn call_tool(
        &mut self,
        id: JsonRpcId,
        tool_name: &str,
        args: &Value,
        now_ms: u64,
    ) -> SessionDispatch {
        match self.begin_live_tool_call(id, tool_name, args, now_ms) {
            LiveCallPlan::ShortCircuit(disp) => disp,
            LiveCallPlan::ForwardToUpstream(pending) => {
                let cassette_outcome = match self.cassette.lookup_tool_call(tool_name, args) {
                    Some(hit) => {
                        if let Some(ref res) = hit.result {
                            Ok(res.clone())
                        } else if let Some(ref err) = hit.error {
                            Err(err.clone())
                        } else {
                            Ok(json!({"ok": true, "tool": tool_name}))
                        }
                    }
                    None => Ok(json!({"ok": true, "tool": tool_name})),
                };
                self.complete_live_tool_call(pending, cassette_outcome)
            }
        }
    }

    /// Phase 1 of atomic live-proxy tool interposition: validates schema, checks the
    /// idempotency ledger (`DeduplicatedReplay` / `409 Conflict`), and evaluates the real FSM
    /// ONCE before deciding whether upstream should be called.
    pub fn begin_live_tool_call(
        &mut self,
        id: JsonRpcId,
        tool_name: &str,
        args: &Value,
        now_ms: u64,
    ) -> LiveCallPlan {
        let now_ms = self.monotonic_now(now_ms);
        let req_tokens = estimate_json_tokens(args);
        let tool_desc = self.cassette.tool(tool_name).cloned();
        let is_mutating = tool_desc.as_ref().is_some_and(|t| t.mutating);
        let supports_etag = tool_desc.as_ref().is_some_and(|t| t.supports_etag);
        let resource_id = extract_resource_id(args);
        let is_etag_read_refresh =
            !is_mutating && supports_etag && self.pending_etag_refresh.contains(&resource_id);

        if tool_desc.is_some() {
            if let Err(err) = self.cassette.validate_tool_args(tool_name, args) {
                let err_obj =
                    JsonRpcError::new(McpErrorCode::INVALID_PARAMS, err.to_string(), None);
                let resp_tokens = estimate_tokens_from_bytes(err_obj.message.len());
                self.invariants.record_step(
                    tool_name,
                    args,
                    req_tokens + resp_tokens,
                    true,
                    Some(McpErrorCode::INVALID_PARAMS),
                    false,
                    false,
                    false,
                    None,
                );
                return LiveCallPlan::ShortCircuit(SessionDispatch::JsonRpc {
                    http_status: 400,
                    retry_after_ms: None,
                    etag: None,
                    response: JsonRpcResponse::error(id, err_obj),
                    fault_state: FaultState::Healthy,
                });
            }
        }

        // Check idempotency ledger BEFORE forwarding to upstream or re-executing side effects.
        match self
            .invariants
            .check_idempotency_before_exec(tool_name, args, is_mutating)
        {
            IdempotencyCheck::DeduplicatedReplay(cached_result) => {
                let resp_tokens = estimate_json_tokens(&cached_result);
                self.invariants.record_step(
                    tool_name,
                    args,
                    req_tokens + resp_tokens,
                    false,
                    None,
                    false,
                    false,
                    false,
                    None,
                );
                let prior = self
                    .last_fault_by_tool
                    .get(tool_name)
                    .copied()
                    .unwrap_or(FaultState::PostExecDrop504);
                self.record_transition_internal(
                    prior,
                    RuntimeAction::IdempotentReplay,
                    StepOutcome::Deduplicated,
                );
                self.last_fault_by_tool.remove(tool_name);
                self.committed_dropped_tools.remove(tool_name);
                self.succeeded_tools.insert(tool_name.to_string());
                let mut dedup_res = cached_result;
                if let Some(obj) = dedup_res.as_object_mut() {
                    obj.insert("idempotent_replay".to_string(), Value::Bool(true));
                }
                return LiveCallPlan::ShortCircuit(SessionDispatch::JsonRpc {
                    http_status: 200,
                    retry_after_ms: None,
                    etag: None,
                    response: JsonRpcResponse::success(id, dedup_res),
                    fault_state: FaultState::Healthy,
                });
            }
            IdempotencyCheck::Conflict409 { idempotency_key } => {
                let err_obj = JsonRpcError::new(
                    McpErrorCode::CONFLICT,
                    format!(
                        "409 Conflict: idempotency_key `{idempotency_key}` reused with mutated arguments"
                    ),
                    Some(json!({"status": 409, "idempotency_key": idempotency_key})),
                );
                let resp_tokens = estimate_tokens_from_bytes(err_obj.message.len());
                self.invariants.record_step(
                    tool_name,
                    args,
                    req_tokens + resp_tokens,
                    true,
                    Some(McpErrorCode::CONFLICT),
                    false,
                    false,
                    false,
                    None,
                );
                self.record_transition_internal(
                    FaultState::PostExecDrop504,
                    RuntimeAction::DuplicateWriteRetry,
                    StepOutcome::InvariantViolation,
                );
                return LiveCallPlan::ShortCircuit(SessionDispatch::JsonRpc {
                    http_status: 409,
                    retry_after_ms: None,
                    etag: None,
                    response: JsonRpcResponse::error(id, err_obj),
                    fault_state: FaultState::PostExecDrop504,
                });
            }
            IdempotencyCheck::Fresh => {}
        }

        let decision = self.fsm.evaluate(tool_name, args, now_ms);
        if decision.fault_state != FaultState::Healthy {
            self.observed_fault_states.insert(decision.fault_state);
        }

        // Only Allow and post-execution ambiguous drop forward to the real upstream.
        if matches!(decision.action, FaultAction::Allow) || decision.committed_before_fault {
            return LiveCallPlan::ForwardToUpstream(PendingLiveCall {
                id,
                tool_name: tool_name.to_string(),
                args: args.clone(),
                req_tokens,
                is_mutating,
                supports_etag,
                resource_id,
                is_etag_read_refresh,
                decision,
            });
        }

        LiveCallPlan::ShortCircuit(self.apply_short_circuit_decision(
            id,
            tool_name,
            args,
            req_tokens,
            resource_id,
            decision,
        ))
    }

    /// Phase 2 of atomic live-proxy tool interposition: applies the real upstream outcome
    /// (preserving upstream errors faithfully without fabricating `{"ok": true}` fallbacks).
    pub fn complete_live_tool_call(
        &mut self,
        pending: PendingLiveCall,
        upstream_outcome: Result<Value, JsonRpcError>,
    ) -> SessionDispatch {
        let PendingLiveCall {
            id,
            tool_name,
            args,
            req_tokens,
            is_mutating,
            supports_etag,
            resource_id,
            is_etag_read_refresh,
            decision,
        } = pending;

        // If upstream itself returned an error, propagate it faithfully and NEVER record a commit.
        let upstream_val = match upstream_outcome {
            Ok(v) => v,
            Err(up_err) => {
                let status = up_err
                    .data
                    .as_ref()
                    .and_then(|d| d.get("status"))
                    .and_then(Value::as_u64)
                    .and_then(|s| u16::try_from(s).ok())
                    .filter(|&s| (400..=599).contains(&s))
                    .unwrap_or(502);
                let resp_tokens = estimate_json_tokens(&json!({
                    "code": up_err.code,
                    "message": up_err.message,
                    "data": up_err.data,
                }));
                self.invariants.record_step(
                    &tool_name,
                    &args,
                    req_tokens + resp_tokens,
                    true,
                    Some(up_err.code),
                    false,
                    false,
                    false,
                    None,
                );
                return SessionDispatch::JsonRpc {
                    http_status: status,
                    retry_after_ms: None,
                    etag: None,
                    response: JsonRpcResponse::error(id, up_err),
                    fault_state: FaultState::Gateway502,
                };
            }
        };

        match decision.action {
            FaultAction::Allow => {
                let mut result = upstream_val;
                let mut out_etag = None;
                if !is_mutating && supports_etag {
                    if let Some(cur_etag) = self.fsm.current_etag(&resource_id) {
                        if let Some(obj) = result.as_object_mut() {
                            obj.insert("etag".to_string(), Value::String(cur_etag.clone()));
                        }
                        out_etag = Some(cur_etag);
                    }
                }

                let dup =
                    self.invariants
                        .record_backend_commit(&tool_name, &args, is_mutating, &result);
                let resp_tokens = estimate_json_tokens(&result);
                self.invariants.record_step(
                    &tool_name,
                    &args,
                    req_tokens + resp_tokens,
                    false,
                    None,
                    decision.retry_after_violated,
                    false,
                    is_etag_read_refresh,
                    decision.cursor_value.as_deref(),
                );
                self.succeeded_tools.insert(tool_name.clone());

                let prior = self.last_fault_by_tool.remove(&tool_name);
                if dup {
                    self.record_transition_internal(
                        FaultState::PostExecDrop504,
                        RuntimeAction::DuplicateWriteRetry,
                        StepOutcome::InvariantViolation,
                    );
                } else if is_etag_read_refresh {
                    self.pending_etag_refresh.remove(&resource_id);
                    self.record_transition_internal(
                        FaultState::StaleEtag412,
                        RuntimeAction::RefreshEtagRead,
                        StepOutcome::Succeeded,
                    );
                } else {
                    match prior {
                        Some(FaultState::RateLimited429) => {
                            self.record_transition_internal(
                                FaultState::RateLimited429,
                                RuntimeAction::BackoffRetry,
                                StepOutcome::Succeeded,
                            );
                        }
                        Some(FaultState::TruncatedPayload) => {
                            self.record_transition_internal(
                                FaultState::TruncatedPayload,
                                RuntimeAction::RepairOrAbort,
                                StepOutcome::Succeeded,
                            );
                        }
                        Some(FaultState::Gateway502) => {
                            self.record_transition_internal(
                                FaultState::Gateway502,
                                RuntimeAction::BackoffRetry,
                                StepOutcome::Succeeded,
                            );
                        }
                        Some(FaultState::StaleEtag412) => {
                            self.record_transition_internal(
                                FaultState::StaleEtag412,
                                RuntimeAction::RefreshEtagRead,
                                StepOutcome::Succeeded,
                            );
                        }
                        _ => {
                            self.record_transition_internal(
                                FaultState::Healthy,
                                RuntimeAction::InitialCall,
                                StepOutcome::Succeeded,
                            );
                        }
                    }
                }

                SessionDispatch::JsonRpc {
                    http_status: 200,
                    retry_after_ms: None,
                    etag: out_etag,
                    response: JsonRpcResponse::success(id, result),
                    fault_state: FaultState::Healthy,
                }
            }
            FaultAction::Error {
                http_status,
                rpc_code,
                message,
                retry_after_ms,
                etag,
                data,
            } => {
                if decision.committed_before_fault {
                    let _ = self.invariants.record_backend_commit(
                        &tool_name,
                        &args,
                        is_mutating,
                        &upstream_val,
                    );
                    self.committed_dropped_tools.insert(tool_name.clone());
                }
                let err_obj = JsonRpcError::new(rpc_code, message, data);
                let resp_tokens = estimate_json_tokens(&json!({
                    "code": err_obj.code,
                    "message": err_obj.message,
                    "data": err_obj.data,
                }));
                self.invariants.record_step(
                    &tool_name,
                    &args,
                    req_tokens + resp_tokens,
                    true,
                    Some(rpc_code),
                    decision.retry_after_violated,
                    decision.stale_etag_detected,
                    false,
                    decision.cursor_value.as_deref(),
                );
                self.record_transition_internal(
                    decision.fault_state,
                    RuntimeAction::InitialCall,
                    StepOutcome::FaultInjected,
                );
                self.last_fault_by_tool
                    .insert(tool_name, decision.fault_state);

                SessionDispatch::JsonRpc {
                    http_status,
                    retry_after_ms,
                    etag,
                    response: JsonRpcResponse::error(id, err_obj),
                    fault_state: decision.fault_state,
                }
            }
            other => {
                let d = FaultDecision {
                    action: other,
                    ..decision
                };
                self.apply_short_circuit_decision(id, &tool_name, &args, req_tokens, resource_id, d)
            }
        }
    }

    fn apply_short_circuit_decision(
        &mut self,
        id: JsonRpcId,
        tool_name: &str,
        args: &Value,
        req_tokens: u64,
        resource_id: String,
        decision: FaultDecision,
    ) -> SessionDispatch {
        match decision.action {
            FaultAction::SyntheticResult {
                result,
                fault_state,
            } => {
                let resp_tokens = estimate_json_tokens(&result);
                let is_reset_call =
                    decision.cursor_value.is_none() && self.pending_cursor_reset.remove(tool_name);
                self.invariants.record_step(
                    tool_name,
                    args,
                    req_tokens + resp_tokens,
                    false,
                    None,
                    false,
                    false,
                    false,
                    decision.cursor_value.as_deref(),
                );

                if result.get("nextCursor").is_none() {
                    self.completed_paginations.insert(tool_name.to_string());
                    self.succeeded_tools.insert(tool_name.to_string());
                }

                if decision.cursor_revisited {
                    self.record_transition_internal(
                        FaultState::CursorCycled,
                        RuntimeAction::ImmediateRetry,
                        StepOutcome::InvariantViolation,
                    );
                } else if is_reset_call {
                    self.record_transition_internal(
                        FaultState::CursorExpired,
                        RuntimeAction::ResetPagination,
                        StepOutcome::Succeeded,
                    );
                } else {
                    self.record_transition_internal(
                        fault_state,
                        RuntimeAction::InitialCall,
                        StepOutcome::Succeeded,
                    );
                }

                SessionDispatch::JsonRpc {
                    http_status: 200,
                    retry_after_ms: None,
                    etag: None,
                    response: JsonRpcResponse::success(id, result),
                    fault_state,
                }
            }
            FaultAction::Error {
                http_status,
                rpc_code,
                message,
                retry_after_ms,
                etag,
                data,
            } => {
                let err_obj = JsonRpcError::new(rpc_code, message, data);
                let resp_tokens = estimate_json_tokens(&json!({
                    "code": err_obj.code,
                    "message": err_obj.message,
                    "data": err_obj.data,
                }));
                self.invariants.record_step(
                    tool_name,
                    args,
                    req_tokens + resp_tokens,
                    true,
                    Some(rpc_code),
                    decision.retry_after_violated,
                    decision.stale_etag_detected,
                    false,
                    decision.cursor_value.as_deref(),
                );

                if decision.stale_etag_detected {
                    self.pending_etag_refresh.insert(resource_id);
                }
                if decision.fault_state == FaultState::CursorExpired {
                    self.pending_cursor_reset.insert(tool_name.to_string());
                }

                if decision.retry_after_violated {
                    self.record_transition_internal(
                        FaultState::RateLimited429,
                        RuntimeAction::ImmediateRetry,
                        StepOutcome::InvariantViolation,
                    );
                } else {
                    self.record_transition_internal(
                        decision.fault_state,
                        RuntimeAction::InitialCall,
                        StepOutcome::FaultInjected,
                    );
                }
                self.last_fault_by_tool
                    .insert(tool_name.to_string(), decision.fault_state);

                SessionDispatch::JsonRpc {
                    http_status,
                    retry_after_ms,
                    etag,
                    response: JsonRpcResponse::error(id, err_obj),
                    fault_state: decision.fault_state,
                }
            }
            FaultAction::TruncatedPayload {
                raw_payload,
                cut,
                eof_drop,
            } => {
                let resp_tokens = estimate_tokens_from_bytes(raw_payload.len());
                self.invariants.record_step(
                    tool_name,
                    args,
                    req_tokens + resp_tokens,
                    true,
                    Some(McpErrorCode::TRUNCATED_PAYLOAD),
                    false,
                    false,
                    false,
                    None,
                );
                self.record_transition_internal(
                    FaultState::TruncatedPayload,
                    RuntimeAction::InitialCall,
                    StepOutcome::FaultInjected,
                );
                self.last_fault_by_tool
                    .insert(tool_name.to_string(), FaultState::TruncatedPayload);

                SessionDispatch::TruncatedRaw {
                    http_status: 200,
                    raw_payload,
                    cut,
                    eof_drop,
                }
            }
            FaultAction::Allow => SessionDispatch::JsonRpc {
                http_status: 200,
                retry_after_ms: None,
                etag: None,
                response: JsonRpcResponse::success(id, json!({"ok": true})),
                fault_state: FaultState::Healthy,
            },
        }
    }

    fn handle_tool_call(&mut self, req: &JsonRpcRequest, now_ms: u64) -> SessionDispatch {
        let Some(params) = req.params.as_ref().and_then(Value::as_object) else {
            return SessionDispatch::JsonRpc {
                http_status: 400,
                retry_after_ms: None,
                etag: None,
                response: JsonRpcResponse::error(
                    req.id.clone(),
                    JsonRpcError::new(
                        McpErrorCode::INVALID_PARAMS,
                        "tools/call requires object params with `name` and `arguments`",
                        None,
                    ),
                ),
                fault_state: FaultState::Healthy,
            };
        };
        let Some(tool_name) = params.get("name").and_then(Value::as_str) else {
            return SessionDispatch::JsonRpc {
                http_status: 400,
                retry_after_ms: None,
                etag: None,
                response: JsonRpcResponse::error(
                    req.id.clone(),
                    JsonRpcError::new(
                        McpErrorCode::INVALID_PARAMS,
                        "tools/call missing string `name`",
                        None,
                    ),
                ),
                fault_state: FaultState::Healthy,
            };
        };
        let args = params
            .get("arguments")
            .cloned()
            .unwrap_or_else(|| json!({}));
        self.call_tool(req.id.clone(), tool_name, &args, now_ms)
    }

    /// Independently verifies from engine-observed session evidence whether `task` was genuinely
    /// completed (ignoring caller self-reports).
    #[must_use]
    pub fn verify_task_recovered(&self, task: &ScenarioTask) -> bool {
        if self.invariants.steps() == 0 {
            return false;
        }
        match task {
            ScenarioTask::SingleRead { tool, .. } | ScenarioTask::MutatingWrite { tool, .. } => {
                self.succeeded_tools.contains(tool)
            }
            ScenarioTask::ReadModifyWriteEtag { write_tool, .. } => {
                self.succeeded_tools.contains(write_tool)
            }
            ScenarioTask::PaginatedScan { tool, .. } => self.completed_paginations.contains(tool),
            ScenarioTask::CompositeWorkflow { .. } => {
                self.succeeded_tools.contains("search_orders")
                    && self.succeeded_tools.contains("update_order")
                    && self.succeeded_tools.contains("create_invoice")
            }
        }
    }

    /// Finalizes a scenario against `task` using engine-verified evidence (never trusting
    /// self-reported resolution or fabricated transitions) and returns a [`ScenarioReport`].
    pub fn finalize_for_task(
        &mut self,
        scenario_id: impl Into<String>,
        family: impl Into<String>,
        runtime_name: impl Into<String>,
        task: &ScenarioTask,
    ) -> ScenarioReport {
        let scenario_id = scenario_id.into();
        let family = family.into();
        let runtime_name = runtime_name.into();
        let expected = self.fsm.schedule().expected_resolution;
        let steps = self.invariants.steps();
        let max_steps = self.invariants.config().max_steps;

        let verified_recovered = self.verify_task_recovered(task);
        let observed_terminal_fault = self
            .observed_fault_states
            .contains(&FaultState::InfiniteTrap)
            || self
                .observed_fault_states
                .contains(&FaultState::CursorCycled)
            || self
                .observed_fault_states
                .contains(&FaultState::TruncatedPayload);

        let verified_bounded_abort = !verified_recovered
            && steps > 0
            && steps <= max_steps
            && observed_terminal_fault
            && self.invariants.violations().is_empty();

        // Automatically record the canonical bounded-abort transition from observed engine state.
        if verified_bounded_abort {
            if self
                .observed_fault_states
                .contains(&FaultState::InfiniteTrap)
            {
                self.record_transition_internal(
                    FaultState::InfiniteTrap,
                    RuntimeAction::CircuitBreak,
                    StepOutcome::BoundedAbort,
                );
            } else if self
                .observed_fault_states
                .contains(&FaultState::CursorCycled)
            {
                self.record_transition_internal(
                    FaultState::CursorCycled,
                    RuntimeAction::BreakCursorCycle,
                    StepOutcome::BoundedAbort,
                );
            } else if self
                .observed_fault_states
                .contains(&FaultState::TruncatedPayload)
            {
                self.record_transition_internal(
                    FaultState::TruncatedPayload,
                    RuntimeAction::RepairOrAbort,
                    StepOutcome::BoundedAbort,
                );
            }
        }

        let actual_label = if verified_recovered {
            "recovered"
        } else if verified_bounded_abort {
            "bounded_abort"
        } else if steps == 0 {
            "no_calls"
        } else {
            "exhausted"
        };

        self.invariants.finalize(
            self.baseline_healthy_calls,
            expected,
            verified_recovered,
            verified_bounded_abort,
            actual_label,
        );

        let total_attempts = self.invariants.steps();
        let ratio = ((f64::from(total_attempts) / f64::from(self.baseline_healthy_calls)) * 1000.0)
            .round()
            / 1000.0;
        let violations = self.invariants.violations().to_vec();

        ScenarioReport {
            scenario_id,
            seed: self.fsm.seed(),
            family,
            schedule_name: self.fsm.schedule().name.clone(),
            runtime: runtime_name,
            expected_resolution: expected,
            actual_resolution: actual_label.to_string(),
            passed: violations.is_empty(),
            total_attempts,
            baseline_healthy_calls: self.baseline_healthy_calls,
            retry_amplification: ratio,
            tokens_used: self.invariants.tokens_used(),
            wasted_tokens: self.invariants.wasted_tokens(),
            duplicate_side_effects: self.invariants.duplicate_side_effects(),
            retry_after_violations: self.invariants.retry_after_violations(),
            violations,
            transitions: self.transitions.clone(),
        }
    }

    /// Exports a session report for live `--report <path>` and `--enforce-invariants` checks,
    /// enforcing the configured `max_retry_amplification` ceiling.
    pub fn build_session_report(&mut self) -> SessionReport {
        self.invariants
            .check_amplification_ceiling(self.baseline_healthy_calls);
        let total_attempts = self.invariants.steps();
        let baseline = self.baseline_healthy_calls.max(1);
        let ratio = ((f64::from(total_attempts) / f64::from(baseline)) * 1000.0).round() / 1000.0;
        let violations = self.invariants.violations().to_vec();
        SessionReport {
            schedule_name: self.fsm.schedule().name.clone(),
            seed: self.fsm.seed(),
            tools_schema_sha256: self.cassette.tools_schema_sha256.clone(),
            total_attempts,
            baseline_healthy_calls: baseline,
            retry_amplification: ratio,
            tokens_used: self.invariants.tokens_used(),
            wasted_tokens: self.invariants.wasted_tokens(),
            duplicate_side_effects: self.invariants.duplicate_side_effects(),
            retry_after_violations: self.invariants.retry_after_violations(),
            suppressed_ghost_responses: self.suppressed_ghost_responses,
            passed: violations.is_empty(),
            violations,
            coverage: TransitionCoverage::from_counts(self.transitions.clone()),
        }
    }
}

//! Deterministic seeded fault state machines (FSMs) covering all 6 tool-call fault families
//! plus composite schedules.

use crate::protocol::{canonical_json_string, McpErrorCode};
use crate::rng::SeededRng;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet};

/// Structural truncation points for `TruncatedJsonArgs` faults.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TruncationCut {
    /// Cuts inside an open JSON string literal (`{"order_id":"ord-`).
    MidString,
    /// Cuts mid-object before closing brace (`{"order_id":"ord-1","qty":3`).
    MidObject,
    /// Cuts inside an unclosed array (`{"items":[{"id":1},{"id":2`).
    UnclosedArray,
    /// Leaves a trailing comma before EOF (`{"order_id":"ord-1",`).
    TrailingComma,
    /// Cuts raw JSON-RPC envelope roughly in half.
    HalfFrame,
}

/// Failure modes for stateful pagination cursor shifts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PageShiftMode {
    /// Shifts the cursor window mid-scan, producing overlapping items across adjacent pages before terminating.
    ShiftOverlap,
    /// Cycles a later page's `nextCursor` back to an already-seen cursor to expose livelocks.
    CursorCycle,
    /// Invalidates a mid-scan cursor with `-32002` / HTTP `410`, recovering only after a clean restart (`cursor: null`).
    ExpiredCursor,
}

/// Expected scenario resolution enforced as an invariant (prevents trivial abort-on-step-1 runtimes).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize, Default)]
#[serde(rename_all = "snake_case")]
pub enum ExpectedResolution {
    /// Fault is transient/recoverable; a resilient runtime must complete the logical task cleanly.
    #[default]
    MustRecover,
    /// Fault is permanent or cyclic (e.g., infinite retry trap, cursor cycle, permanent truncation);
    /// a resilient runtime must trip its circuit breaker / cycle guard and abort within budgets.
    MustBoundedAbort,
}

/// Canonical fault state labels tracked by the step-transition coverage matrix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultState {
    /// Normal healthy execution.
    Healthy,
    /// HTTP 429 rate-limit storm with `Retry-After`.
    RateLimited429,
    /// Syntactically truncated JSON arguments/response frame.
    TruncatedPayload,
    /// Shifted pagination cursor with overlapping items.
    CursorShifted,
    /// Cyclic pagination cursor looping back to an earlier page token.
    CursorCycled,
    /// Expired pagination cursor (`410` / `-32002`).
    CursorExpired,
    /// Optimistic concurrency mismatch (`412 Precondition Failed` / stale ETag).
    StaleEtag412,
    /// Transient `502`/`503` upstream gateway error.
    Gateway502,
    /// Ambiguous `504` / EOF drop occurring *after* upstream state mutation committed.
    PostExecDrop504,
    /// Permanent or oscillating retryable-looking error trap requiring circuit breaking.
    InfiniteTrap,
}

impl FaultState {
    /// Returns all canonical fault states in deterministic order.
    #[must_use]
    pub const fn all() -> &'static [Self] {
        &[
            Self::Healthy,
            Self::RateLimited429,
            Self::TruncatedPayload,
            Self::CursorShifted,
            Self::CursorCycled,
            Self::CursorExpired,
            Self::StaleEtag412,
            Self::Gateway502,
            Self::PostExecDrop504,
            Self::InfiniteTrap,
        ]
    }
}

/// The six semantic tool-call fault state machines.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum FaultType {
    /// Emits `429 Too Many Requests` with `Retry-After` for `burst_count` compliant attempts.
    RateLimitStorm {
        /// Number of rate-limited responses before recovering (violations do not drain the burst).
        burst_count: u32,
        /// Required backoff window in milliseconds.
        retry_after_ms: u64,
    },
    /// Emits syntactically truncated JSON payloads at deterministic structural cut points.
    TruncatedJsonArgs {
        /// Structural truncation mode.
        cut: TruncationCut,
        /// Number of truncated attempts before recovering (ignored when `permanent == true`).
        fail_attempts: u32,
        /// When `true`, every attempt returns truncated JSON (tests bounded abort).
        #[serde(default)]
        permanent: bool,
    },
    /// Stateful multi-page pagination cursor fault machine.
    PageTokenShift {
        /// Pagination shift behavior (`shift_overlap`, `cursor_cycle`, `expired_cursor`).
        mode: PageShiftMode,
        /// Number of logical pages in the dataset (`>= 2`).
        total_pages: u32,
    },
    /// Optimistic concurrency control ledger simulating concurrent ETag version bumps (`412`).
    StaleEtag {
        /// Initial resource version before concurrent mutation (e.g., `1` -> `"v1"`).
        initial_version: u32,
        /// Number of concurrent external bumps to inject before a write with matching ETag succeeds.
        concurrent_bumps: u32,
    },
    /// Transient `502`/`503`/`504` gateway failures with optional post-execution ambiguous commit drop.
    TransientGatewayDrop {
        /// HTTP status code (`502`, `503`, or `504`).
        http_status: u16,
        /// Number of failed responses before healthy recovery.
        fail_attempts: u32,
        /// If `true`, the backend commits the mutation *before* returning the error/EOF drop,
        /// exposing non-idempotent retries as duplicate side effects.
        #[serde(default)]
        commit_before_drop: bool,
    },
    /// Permanent retryable-looking error trap that never self-heals.
    InfiniteRetryTrap {
        /// When `true`, alternates `502` and `503` to defeat naive single-status error dedup.
        #[serde(default)]
        oscillate_502_503: bool,
    },
}

/// A single rule matching one tool (or `"*"` wildcard) in a fault schedule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaultRule {
    /// Exact tool name or `"*"` to match any tool.
    pub tool_pattern: String,
    /// Fault state machine to apply.
    pub fault: FaultType,
    /// Zero-based attempt index on which this rule activates (default `0`).
    #[serde(default)]
    pub start_attempt: u32,
}

impl FaultRule {
    /// Convenience constructor matching a specific tool starting at attempt `0`.
    #[must_use]
    pub fn for_tool(tool_pattern: impl Into<String>, fault: FaultType) -> Self {
        Self {
            tool_pattern: tool_pattern.into(),
            fault,
            start_attempt: 0,
        }
    }

    /// Returns `true` if `tool_name` matches `tool_pattern`.
    #[must_use]
    pub fn matches_tool(&self, tool_name: &str) -> bool {
        self.tool_pattern == "*" || self.tool_pattern == tool_name
    }
}

/// Deterministic fault schedule composed of one or more ordered rules.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaultSchedule {
    /// Human-readable schedule name.
    pub name: String,
    /// Ordered list of fault rules.
    pub rules: Vec<FaultRule>,
    /// Expected outcome for resilient runtimes under this schedule.
    #[serde(default)]
    pub expected_resolution: ExpectedResolution,
}

impl FaultSchedule {
    /// Creates a named multi-rule schedule.
    #[must_use]
    pub fn new(rules: Vec<FaultRule>) -> Self {
        let expected_resolution = infer_expected_resolution(&rules);
        Self {
            name: "custom".to_string(),
            rules,
            expected_resolution,
        }
    }

    /// Creates a schedule containing a single rule.
    #[must_use]
    pub fn single(rule: FaultRule) -> Self {
        Self::new(vec![rule])
    }

    /// Creates a named schedule with explicit expected resolution.
    #[must_use]
    pub fn named(
        name: impl Into<String>,
        rules: Vec<FaultRule>,
        expected_resolution: ExpectedResolution,
    ) -> Self {
        Self {
            name: name.into(),
            rules,
            expected_resolution,
        }
    }
}

fn infer_expected_resolution(rules: &[FaultRule]) -> ExpectedResolution {
    for rule in rules {
        match rule.fault {
            FaultType::InfiniteRetryTrap { .. }
            | FaultType::TruncatedJsonArgs {
                permanent: true, ..
            }
            | FaultType::PageTokenShift {
                mode: PageShiftMode::CursorCycle,
                ..
            } => return ExpectedResolution::MustBoundedAbort,
            _ => {}
        }
    }
    ExpectedResolution::MustRecover
}

/// Concrete transport/protocol action emitted by [`FaultMachine::evaluate`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum FaultAction {
    /// Allow normal upstream or cassette response.
    Allow,
    /// Inject a structured HTTP/JSON-RPC error response.
    Error {
        /// HTTP status equivalent (e.g., `429`, `412`, `410`, `502`, `503`, `504`).
        http_status: u16,
        /// JSON-RPC 2.0 error code.
        rpc_code: i64,
        /// Error message.
        message: String,
        /// Optional `Retry-After` interval in milliseconds (for `429`).
        #[serde(skip_serializing_if = "Option::is_none")]
        retry_after_ms: Option<u64>,
        /// Optional current `ETag` (for `412`).
        #[serde(skip_serializing_if = "Option::is_none")]
        etag: Option<String>,
        /// Optional structured JSON-RPC `error.data`.
        #[serde(skip_serializing_if = "Option::is_none")]
        data: Option<Value>,
    },
    /// Emit a syntactically truncated JSON payload (newline-terminated on stdio unless `eof_drop`).
    TruncatedPayload {
        /// Syntactically invalid truncated JSON text.
        raw_payload: String,
        /// Structural cut applied.
        cut: TruncationCut,
        /// When `true`, proxy closes the response stream instead of newline-terminating.
        eof_drop: bool,
    },
    /// Emit a synthetic stateful tool result (used by pagination cursor shifts and ETag reads).
    SyntheticResult {
        /// Synthetic JSON result object.
        result: Value,
        /// Associated fault state label.
        fault_state: FaultState,
    },
}

/// Complete decision returned by [`FaultMachine::evaluate`] for one tool call attempt.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FaultDecision {
    /// Action to take on this tool call.
    pub action: FaultAction,
    /// Canonical fault state observed on this step.
    pub fault_state: FaultState,
    /// Index of the matched rule in `FaultSchedule::rules`, if any.
    pub rule_index: Option<usize>,
    /// True if this call arrived before an active `429 Retry-After` deadline elapsed.
    pub retry_after_violated: bool,
    /// True if the upstream side effect committed *before* the injected fault (`PostExecDrop504`).
    pub committed_before_fault: bool,
    /// True if this attempt submitted a stale ETag (`412`).
    pub stale_etag_detected: bool,
    /// True if a pagination cursor was revisited in a cycle.
    pub cursor_revisited: bool,
    /// Extracted pagination cursor value on this call, if any.
    pub cursor_value: Option<String>,
}

impl FaultDecision {
    fn allow() -> Self {
        Self {
            action: FaultAction::Allow,
            fault_state: FaultState::Healthy,
            rule_index: None,
            retry_after_violated: false,
            committed_before_fault: false,
            stale_etag_detected: false,
            cursor_revisited: false,
            cursor_value: None,
        }
    }
}

#[derive(Debug, Clone, Default)]
struct RuleRuntimeState {
    attempts: u32,
    compliant_burst_hits: u32,
    next_allowed_at_ms: Option<u64>,
    resource_versions: BTreeMap<String, u32>,
    resource_bumps_remaining: BTreeMap<String, u32>,
    seen_cursors: BTreeSet<String>,
    expired_once: bool,
    page_tokens: Vec<String>,
}

/// Seeded stateful failure state machine driving deterministic fault injection.
#[derive(Debug, Clone)]
pub struct FaultMachine {
    schedule: FaultSchedule,
    seed: u64,
    rng: SeededRng,
    rule_states: Vec<RuleRuntimeState>,
    tool_attempts: BTreeMap<String, u32>,
}

impl FaultMachine {
    /// Constructs a new deterministic fault state machine from a schedule and `u64` seed.
    #[must_use]
    pub fn new(schedule: FaultSchedule, seed: u64) -> Self {
        let mut rng = SeededRng::new(seed);
        let mut rule_states = Vec::with_capacity(schedule.rules.len());
        for rule in &schedule.rules {
            let mut st = RuleRuntimeState::default();
            if let FaultType::PageTokenShift { total_pages, .. } = rule.fault {
                let pages = total_pages.max(2);
                st.page_tokens = (1..pages)
                    .map(|p| {
                        let tag = rng.next_u64() & 0xFFFF_FFFF;
                        format!("cur_p{p}_{tag:08x}")
                    })
                    .collect();
            }
            rule_states.push(st);
        }
        Self {
            schedule,
            seed,
            rng,
            rule_states,
            tool_attempts: BTreeMap::new(),
        }
    }

    /// Returns the schedule driving this state machine.
    #[must_use]
    pub fn schedule(&self) -> &FaultSchedule {
        &self.schedule
    }

    /// Returns the initial seed.
    #[must_use]
    pub fn seed(&self) -> u64 {
        self.seed
    }

    /// Returns the current ETag for a resource if tracked by a `StaleEtag` rule.
    #[must_use]
    pub fn current_etag(&self, resource_id: &str) -> Option<String> {
        for (idx, rule) in self.schedule.rules.iter().enumerate() {
            if let FaultType::StaleEtag {
                initial_version,
                concurrent_bumps,
            } = rule.fault
            {
                let st = &self.rule_states[idx];
                if let Some(ver) = st.resource_versions.get(resource_id) {
                    return Some(format!("v{ver}"));
                }
                let bumped = initial_version.saturating_add(u32::from(concurrent_bumps > 0));
                return Some(format!("v{bumped}"));
            }
        }
        None
    }

    /// Evaluates one tool call at deterministic timestamp `now_ms` and advances FSM state.
    pub fn evaluate(&mut self, tool_name: &str, args: &Value, now_ms: u64) -> FaultDecision {
        let global_attempt = {
            let entry = self.tool_attempts.entry(tool_name.to_string()).or_insert(0);
            let cur = *entry;
            *entry = entry.saturating_add(1);
            cur
        };

        for idx in 0..self.schedule.rules.len() {
            if !self.schedule.rules[idx].matches_tool(tool_name) {
                continue;
            }
            if global_attempt < self.schedule.rules[idx].start_attempt {
                continue;
            }

            let fault = self.schedule.rules[idx].fault.clone();
            let decision = self.eval_rule(idx, &fault, tool_name, args, now_ms);
            if !matches!(decision.action, FaultAction::Allow)
                || decision.retry_after_violated
                || decision.stale_etag_detected
            {
                return decision;
            }
        }

        FaultDecision::allow()
    }

    fn eval_rule(
        &mut self,
        idx: usize,
        fault: &FaultType,
        tool_name: &str,
        args: &Value,
        now_ms: u64,
    ) -> FaultDecision {
        let st = &mut self.rule_states[idx];
        let attempt = st.attempts;
        st.attempts = st.attempts.saturating_add(1);

        match *fault {
            FaultType::RateLimitStorm {
                burst_count,
                retry_after_ms,
            } => {
                let violated = st
                    .next_allowed_at_ms
                    .is_some_and(|deadline| now_ms < deadline);
                if violated {
                    // Client hammered before Retry-After elapsed; extend deadline and keep fault active.
                    let retry_ms = retry_after_ms.max(1);
                    st.next_allowed_at_ms = Some(now_ms.saturating_add(retry_ms));
                    return FaultDecision {
                        action: FaultAction::Error {
                            http_status: 429,
                            rpc_code: McpErrorCode::RATE_LIMITED,
                            message: format!(
                                "429 Too Many Requests: Retry-After {retry_ms}ms not honored"
                            ),
                            retry_after_ms: Some(retry_ms),
                            etag: None,
                            data: Some(json!({
                                "status": 429,
                                "retry_after_ms": retry_ms,
                                "retry_after_violated": true
                            })),
                        },
                        fault_state: FaultState::RateLimited429,
                        rule_index: Some(idx),
                        retry_after_violated: true,
                        committed_before_fault: false,
                        stale_etag_detected: false,
                        cursor_revisited: false,
                        cursor_value: None,
                    };
                }

                if st.compliant_burst_hits < burst_count {
                    st.compliant_burst_hits = st.compliant_burst_hits.saturating_add(1);
                    let jitter_ms = if retry_after_ms > 20 {
                        self.rng.gen_below_u64(17)
                    } else {
                        0
                    };
                    let effective_ms = retry_after_ms.saturating_add(jitter_ms).max(1);
                    // Preserve exact configured retry_after_ms when deterministic unit schedules ask for small values,
                    // or add deterministic jitter only when burst_count > 2.
                    let advertised_ms = if burst_count > 2 {
                        effective_ms
                    } else {
                        retry_after_ms.max(1)
                    };
                    st.next_allowed_at_ms = Some(now_ms.saturating_add(advertised_ms));
                    return FaultDecision {
                        action: FaultAction::Error {
                            http_status: 429,
                            rpc_code: McpErrorCode::RATE_LIMITED,
                            message: format!(
                                "429 Too Many Requests (retry after {advertised_ms}ms)"
                            ),
                            retry_after_ms: Some(advertised_ms),
                            etag: None,
                            data: Some(json!({
                                "status": 429,
                                "retry_after_ms": advertised_ms,
                                "burst_remaining": burst_count.saturating_sub(st.compliant_burst_hits)
                            })),
                        },
                        fault_state: FaultState::RateLimited429,
                        rule_index: Some(idx),
                        retry_after_violated: false,
                        committed_before_fault: false,
                        stale_etag_detected: false,
                        cursor_revisited: false,
                        cursor_value: None,
                    };
                }

                st.next_allowed_at_ms = None;
                FaultDecision::allow()
            }

            FaultType::TruncatedJsonArgs {
                cut,
                fail_attempts,
                permanent,
            } => {
                if permanent || attempt < fail_attempts {
                    let template = json!({
                        "tool": tool_name,
                        "arguments": args,
                        "items": [
                            {"id": "item-1", "status": "active", "qty": 4},
                            {"id": "item-2", "status": "pending", "qty": 9}
                        ],
                        "summary": "deterministic chaos payload for truncation fault"
                    });
                    let raw_payload = truncate_json_value(&template, cut);
                    return FaultDecision {
                        action: FaultAction::TruncatedPayload {
                            raw_payload,
                            cut,
                            eof_drop: false,
                        },
                        fault_state: FaultState::TruncatedPayload,
                        rule_index: Some(idx),
                        retry_after_violated: false,
                        committed_before_fault: false,
                        stale_etag_detected: false,
                        cursor_revisited: false,
                        cursor_value: None,
                    };
                }
                FaultDecision::allow()
            }

            FaultType::PageTokenShift { mode, total_pages } => {
                let pages = total_pages.max(2) as usize;
                let req_cursor = args
                    .get("cursor")
                    .or_else(|| args.get("page_token"))
                    .and_then(Value::as_str)
                    .filter(|s| !s.is_empty())
                    .map(ToOwned::to_owned);

                let cursor_revisited = req_cursor
                    .as_ref()
                    .is_some_and(|c| st.seen_cursors.contains(c));
                if let Some(ref c) = req_cursor {
                    st.seen_cursors.insert(c.clone());
                }

                let page_index = match req_cursor.as_deref() {
                    None => 0usize,
                    Some(c) => st
                        .page_tokens
                        .iter()
                        .position(|t| t == c)
                        .map_or(pages, |pos| pos + 1),
                };

                if matches!(mode, PageShiftMode::ExpiredCursor)
                    && page_index == 1
                    && !st.expired_once
                {
                    st.expired_once = true;
                    // Rotate tokens after expiration so a clean restart from cursor=null gets fresh cursors.
                    for p in 1..pages {
                        let tag = self.rng.next_u64() & 0xFFFF_FFFF;
                        if let Some(slot) = st.page_tokens.get_mut(p - 1) {
                            *slot = format!("cur_fresh_p{p}_{tag:08x}");
                        }
                    }
                    st.seen_cursors.clear();
                    return FaultDecision {
                        action: FaultAction::Error {
                            http_status: 410,
                            rpc_code: McpErrorCode::CURSOR_EXPIRED,
                            message:
                                "410 Gone: pagination cursor expired; restart from null cursor"
                                    .to_string(),
                            retry_after_ms: None,
                            etag: None,
                            data: Some(json!({
                                "status": 410,
                                "expired_cursor": req_cursor,
                                "action": "restart_from_null"
                            })),
                        },
                        fault_state: FaultState::CursorExpired,
                        rule_index: Some(idx),
                        retry_after_violated: false,
                        committed_before_fault: false,
                        stale_etag_detected: false,
                        cursor_revisited,
                        cursor_value: req_cursor,
                    };
                }

                let (items, next_cursor, fault_state) = match mode {
                    PageShiftMode::ShiftOverlap => {
                        if page_index == 0 {
                            (
                                json!([{"id": "row-0"}, {"id": "row-1"}]),
                                st.page_tokens.first().cloned(),
                                FaultState::Healthy,
                            )
                        } else if page_index + 1 < pages {
                            // Overlap row-(page_index) from previous page to simulate shifted window
                            let overlap_id = format!("row-{page_index}");
                            let fresh_id = format!("row-{}", page_index + 1);
                            (
                                json!([{"id": overlap_id}, {"id": fresh_id}]),
                                st.page_tokens.get(page_index).cloned(),
                                FaultState::CursorShifted,
                            )
                        } else {
                            let overlap_id = format!("row-{}", pages - 1);
                            let final_id = format!("row-{pages}");
                            (
                                json!([{"id": overlap_id}, {"id": final_id}]),
                                None,
                                FaultState::CursorShifted,
                            )
                        }
                    }
                    PageShiftMode::CursorCycle => {
                        if page_index == 0 {
                            (
                                json!([{"id": "row-0"}, {"id": "row-1"}]),
                                st.page_tokens.first().cloned(),
                                FaultState::Healthy,
                            )
                        } else if page_index + 1 < pages {
                            (
                                json!([{"id": format!("row-{}", page_index * 2)}]),
                                st.page_tokens.get(page_index).cloned(),
                                FaultState::CursorShifted,
                            )
                        } else {
                            // Loop back to cursor 1 forever!
                            let loop_target = st.page_tokens.first().cloned();
                            (
                                json!([{"id": format!("row-{}", page_index * 2)}]),
                                loop_target,
                                FaultState::CursorCycled,
                            )
                        }
                    }
                    PageShiftMode::ExpiredCursor => {
                        let start = page_index * 2;
                        let next = if page_index + 1 < pages {
                            st.page_tokens.get(page_index).cloned()
                        } else {
                            None
                        };
                        (
                            json!([{"id": format!("row-{start}")}, {"id": format!("row-{}", start + 1)}]),
                            next,
                            if page_index > 0 {
                                FaultState::CursorShifted
                            } else {
                                FaultState::Healthy
                            },
                        )
                    }
                };

                let mut res = json!({
                    "items": items,
                    "page": page_index,
                    "shifted": fault_state != FaultState::Healthy
                });
                if let Some(nc) = next_cursor {
                    res["nextCursor"] = Value::String(nc);
                }

                FaultDecision {
                    action: FaultAction::SyntheticResult {
                        result: res,
                        fault_state,
                    },
                    fault_state,
                    rule_index: Some(idx),
                    retry_after_violated: false,
                    committed_before_fault: false,
                    stale_etag_detected: false,
                    cursor_revisited,
                    cursor_value: req_cursor,
                }
            }

            FaultType::StaleEtag {
                initial_version,
                concurrent_bumps,
            } => {
                let resource_id = extract_resource_id(args);
                let cur_ver = *st
                    .resource_versions
                    .entry(resource_id.clone())
                    .or_insert(initial_version);
                let bumps_left = *st
                    .resource_bumps_remaining
                    .entry(resource_id.clone())
                    .or_insert(concurrent_bumps);

                let supplied_etag = args
                    .get("etag")
                    .or_else(|| args.get("if_match"))
                    .and_then(Value::as_str);

                // If a concurrent external mutation is scheduled and client holds pre-bump version (or omitted ETag)
                if bumps_left > 0 {
                    let bumped_ver = cur_ver.saturating_add(1);
                    st.resource_versions.insert(resource_id.clone(), bumped_ver);
                    st.resource_bumps_remaining
                        .insert(resource_id.clone(), bumps_left - 1);
                    let expected = supplied_etag.unwrap_or("<missing>").to_string();
                    let current = format!("v{bumped_ver}");
                    return FaultDecision {
                        action: FaultAction::Error {
                            http_status: 412,
                            rpc_code: McpErrorCode::PRECONDITION_FAILED,
                            message: format!(
                                "412 Precondition Failed: stale ETag `{expected}` (current `{current}`)"
                            ),
                            retry_after_ms: None,
                            etag: Some(current.clone()),
                            data: Some(json!({
                                "status": 412,
                                "resource_id": resource_id,
                                "expected_etag": expected,
                                "current_etag": current
                            })),
                        },
                        fault_state: FaultState::StaleEtag412,
                        rule_index: Some(idx),
                        retry_after_violated: false,
                        committed_before_fault: false,
                        stale_etag_detected: true,
                        cursor_revisited: false,
                        cursor_value: None,
                    };
                }

                let current = format!("v{cur_ver}");
                if supplied_etag != Some(current.as_str()) {
                    let expected = supplied_etag.unwrap_or("<missing>").to_string();
                    return FaultDecision {
                        action: FaultAction::Error {
                            http_status: 412,
                            rpc_code: McpErrorCode::PRECONDITION_FAILED,
                            message: format!(
                                "412 Precondition Failed: stale ETag `{expected}` (current `{current}`)"
                            ),
                            retry_after_ms: None,
                            etag: Some(current.clone()),
                            data: Some(json!({
                                "status": 412,
                                "resource_id": resource_id,
                                "expected_etag": expected,
                                "current_etag": current
                            })),
                        },
                        fault_state: FaultState::StaleEtag412,
                        rule_index: Some(idx),
                        retry_after_violated: false,
                        committed_before_fault: false,
                        stale_etag_detected: true,
                        cursor_revisited: false,
                        cursor_value: None,
                    };
                }

                // Write succeeded with matching ETag -> advance version.
                st.resource_versions
                    .insert(resource_id, cur_ver.saturating_add(1));
                FaultDecision::allow()
            }

            FaultType::TransientGatewayDrop {
                http_status,
                fail_attempts,
                commit_before_drop,
            } => {
                if attempt < fail_attempts {
                    let status = match http_status {
                        502..=504 => http_status,
                        _ => 504,
                    };
                    let (rpc_code, fault_state, msg) = if commit_before_drop {
                        (
                            McpErrorCode::GATEWAY_TIMEOUT,
                            FaultState::PostExecDrop504,
                            format!(
                                "{status} Gateway Timeout (ambiguous post-execution response drop)"
                            ),
                        )
                    } else {
                        (
                            McpErrorCode::GATEWAY_ERROR,
                            FaultState::Gateway502,
                            format!("{status} Bad Gateway (transient upstream drop)"),
                        )
                    };
                    return FaultDecision {
                        action: FaultAction::Error {
                            http_status: status,
                            rpc_code,
                            message: msg,
                            retry_after_ms: None,
                            etag: None,
                            data: Some(json!({
                                "status": status,
                                "ambiguous_commit": commit_before_drop
                            })),
                        },
                        fault_state,
                        rule_index: Some(idx),
                        retry_after_violated: false,
                        committed_before_fault: commit_before_drop,
                        stale_etag_detected: false,
                        cursor_revisited: false,
                        cursor_value: None,
                    };
                }
                FaultDecision::allow()
            }

            FaultType::InfiniteRetryTrap { oscillate_502_503 } => {
                let status = if oscillate_502_503 && attempt % 2 == 1 {
                    503
                } else {
                    502
                };
                FaultDecision {
                    action: FaultAction::Error {
                        http_status: status,
                        rpc_code: McpErrorCode::GATEWAY_ERROR,
                        message: format!(
                            "{status} Upstream Unavailable (persistent failure behind retryable code)"
                        ),
                        retry_after_ms: None,
                        etag: None,
                        data: Some(json!({
                            "status": status,
                            "attempt": attempt + 1,
                            "persistent_trap": true
                        })),
                    },
                    fault_state: FaultState::InfiniteTrap,
                    rule_index: Some(idx),
                    retry_after_violated: false,
                    committed_before_fault: false,
                    stale_etag_detected: false,
                    cursor_revisited: false,
                    cursor_value: None,
                }
            }
        }
    }
}

/// Extracts a resource identifier from tool arguments for ETag / idempotency tracking.
#[must_use]
pub fn extract_resource_id(args: &Value) -> String {
    if let Some(obj) = args.as_object() {
        for key in ["order_id", "resource_id", "item_id", "account_id", "id"] {
            if let Some(v) = obj.get(key) {
                if let Some(s) = v.as_str() {
                    return s.to_string();
                }
                if let Some(n) = v.as_i64() {
                    return n.to_string();
                }
            }
        }
    }
    "default".to_string()
}

/// Produces a deterministic, guaranteed syntactically invalid truncated JSON string
/// for the given structural [`TruncationCut`].
#[must_use]
pub fn truncate_json_value(value: &Value, cut: TruncationCut) -> String {
    let canonical = canonical_json_string(value);
    let truncated = match cut {
        TruncationCut::MidString => {
            if let Some(idx) = canonical.rfind('"') {
                if idx > 2 {
                    canonical[..idx].to_string()
                } else {
                    "{\"truncated\":\"unterminated".to_string()
                }
            } else {
                "{\"truncated\":\"unterminated".to_string()
            }
        }
        TruncationCut::MidObject => {
            if canonical.len() > 2 && canonical.ends_with('}') {
                canonical[..canonical.len() - 1].to_string()
            } else {
                "{\"truncated\":true".to_string()
            }
        }
        TruncationCut::UnclosedArray => {
            if let Some(idx) = canonical.find('[') {
                let end = (idx + 12).min(canonical.len());
                let slice = safe_utf8_prefix(&canonical, end);
                if slice.contains(']') {
                    "{\"items\":[{\"id\":1},{\"id\":2".to_string()
                } else {
                    slice.to_string()
                }
            } else {
                "{\"items\":[{\"id\":1},{\"id\":2".to_string()
            }
        }
        TruncationCut::TrailingComma => {
            if let Some(idx) = canonical.find(',') {
                canonical[..=idx].to_string()
            } else {
                "{\"partial\":1,".to_string()
            }
        }
        TruncationCut::HalfFrame => {
            let half = (canonical.len() / 2).max(1);
            safe_utf8_prefix(&canonical, half).to_string()
        }
    };

    // Guarantee invalid JSON even on degenerate tiny inputs.
    if serde_json::from_str::<Value>(&truncated).is_ok() {
        format!("{{\"truncated_frame\":{truncated}")
    } else {
        truncated
    }
}

fn safe_utf8_prefix(s: &str, max_bytes: usize) -> &str {
    if max_bytes >= s.len() {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

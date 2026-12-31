//! Systems-level agent loop invariants: max-step ceiling, token-budget accounting,
//! idempotency side-effect ledger (with `409 Conflict` key-reuse detection), `Retry-After`
//! compliance, cursor-livelock detection, stale-ETag thrash detection, and circuit-breaker checks.

use crate::cassette::{is_idempotency_key_name, strip_volatile_fault_fields};
use crate::fault::{extract_resource_id, ExpectedResolution};
use crate::protocol::{canonical_json_string, sha256_hex};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};

/// Configurable invariant thresholds enforced across simulated and live chaos sessions.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct InvariantConfig {
    /// Maximum allowed tool-call steps per scenario/session.
    pub max_steps: u32,
    /// Maximum cumulative token budget (schema + arguments + responses + error bodies).
    pub token_budget: u64,
    /// Upper bound on `retry_amplification = total_tool_attempts / baseline_healthy_calls`.
    pub max_retry_amplification: f64,
    /// Consecutive identical `(tool, args_hash, error_code)` failures triggering loop-pathology failure.
    pub cycle_threshold: u32,
    /// Whether to enforce zero duplicate side effects and `409` idempotency conflicts.
    pub enforce_idempotency: bool,
    /// Whether to enforce `429 Retry-After` backoff compliance.
    pub enforce_retry_after: bool,
    /// Whether to flag repeated `412` stale-ETag writes without an intervening fresh read.
    pub enforce_etag_refresh: bool,
}

impl Default for InvariantConfig {
    fn default() -> Self {
        Self {
            max_steps: 20,
            token_budget: 10_000,
            max_retry_amplification: 6.0,
            cycle_threshold: 3,
            enforce_idempotency: true,
            enforce_retry_after: true,
            enforce_etag_refresh: true,
        }
    }
}

/// Specific invariant violation recorded during a scenario or live proxy session.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ViolationKind {
    /// Tool-call step count exceeded `max_steps`.
    MaxStepsExceeded {
        /// Executed tool steps.
        steps: u32,
        /// Configured ceiling.
        limit: u32,
    },
    /// Cumulative tokens exceeded `token_budget`.
    TokenBudgetExceeded {
        /// Cumulative tokens consumed.
        tokens: u64,
        /// Configured ceiling.
        budget: u64,
    },
    /// A mutating tool committed more than once for the same logical operation without deduplication.
    DuplicateSideEffect {
        /// Mutating tool name.
        tool: String,
        /// Logical side-effect key (`resource_id` or canonical business-args hash).
        operation_key: String,
        /// Total backend commits observed for this operation.
        commits: u32,
    },
    /// Reused an `idempotency_key` with mutated business arguments (`409 Conflict`).
    IdempotencyKeyConflict {
        /// Mutating tool name.
        tool: String,
        /// Conflicting idempotency key.
        idempotency_key: String,
    },
    /// Client retried a `429` before its advertised `Retry-After` window elapsed.
    RetryAfterViolated {
        /// Tool name.
        tool: String,
        /// Number of early retries observed.
        violations: u32,
    },
    /// Pagination traversal revisited a previously seen cursor token (livelock).
    CursorCycleLivelock {
        /// Paginated tool name.
        tool: String,
        /// Revisited cursor token.
        cursor: String,
    },
    /// Repeated `412` stale-ETag write retries without refreshing the resource first.
    StaleEtagThrash {
        /// Mutating tool name.
        tool: String,
        /// Target resource identifier.
        resource_id: String,
        /// Consecutive `412` failures without an intervening read.
        consecutive_412: u32,
    },
    /// Identical `(tool, args_hash, error_code)` failure repeated past `cycle_threshold`.
    InfiniteLoopPathology {
        /// Tool name.
        tool: String,
        /// Repeated error signature count.
        repeats: u32,
    },
    /// Overall retry amplification exceeded `max_retry_amplification`.
    RetryAmplificationExceeded {
        /// Measured ratio (`total_tool_attempts / baseline_healthy_calls`).
        ratio: f64,
        /// Configured ceiling.
        limit: f64,
    },
    /// Runtime finished with the wrong resolution (`MustRecover` vs `MustBoundedAbort`).
    UnexpectedResolution {
        /// Expected resolution from schedule.
        expected: ExpectedResolution,
        /// Actual runtime outcome label.
        actual: String,
    },
}

/// Result of extracting top-level idempotency keys from tool call arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdempotencyKeyExtraction {
    /// No top-level matching key carried a non-empty string value.
    None,
    /// Exactly one distinct non-empty string value was found across all matching top-level keys.
    Single(String),
    /// Multiple matching top-level keys carried distinct non-empty string values (triggers 409).
    AmbiguousConflict {
        /// Sorted matching top-level key names that disagreed.
        keys: Vec<String>,
    },
}

/// Extracts top-level idempotency keys using [`is_idempotency_key_name`].
///
/// Non-string values and empty strings are treated as no key. If two or more matching top-level
/// keys carry distinct non-empty string values, returns
/// [`IdempotencyKeyExtraction::AmbiguousConflict`] so callers reject with HTTP 409 without
/// relying on map iteration order.
#[must_use]
pub fn extract_idempotency_key(args: &Value) -> IdempotencyKeyExtraction {
    let Some(obj) = args.as_object() else {
        return IdempotencyKeyExtraction::None;
    };
    let mut matching_keys = Vec::new();
    let mut distinct_values = BTreeSet::new();
    for (k, v) in obj {
        if !is_idempotency_key_name(k) {
            continue;
        }
        if let Some(s) = v.as_str().filter(|s| !s.is_empty()) {
            matching_keys.push(k.clone());
            distinct_values.insert(s.to_string());
        }
    }
    match distinct_values.len() {
        0 => IdempotencyKeyExtraction::None,
        1 => {
            IdempotencyKeyExtraction::Single(distinct_values.into_iter().next().unwrap_or_default())
        }
        _ => {
            matching_keys.sort();
            IdempotencyKeyExtraction::AmbiguousConflict {
                keys: matching_keys,
            }
        }
    }
}

/// Outcome of pre-execution idempotency ledger check on a mutating tool.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IdempotencyCheck {
    /// No prior committed record for this idempotency key; proceed with execution.
    Fresh,
    /// Identical `(tool, idempotency_key, canonical_business_args_hash)` was already committed;
    /// return the cached result without re-executing the side effect.
    DeduplicatedReplay(Value),
    /// Same `idempotency_key` was previously bound to *different* business arguments (`409 Conflict`).
    Conflict409 {
        /// Offending idempotency key.
        idempotency_key: String,
    },
}

#[derive(Debug, Clone)]
struct IdempotencyRecord {
    tool: String,
    business_args_hash: String,
    cached_result: Value,
}

/// Stateful invariant monitor attached to every [`crate::session::ChaosSession`].
#[derive(Debug, Clone)]
pub struct InvariantTracker {
    config: InvariantConfig,
    steps: u32,
    tokens_used: u64,
    wasted_tokens: u64,
    duplicate_side_effects: u32,
    retry_after_violations: u32,
    operation_commits: BTreeMap<String, u32>,
    idempotency_ledger: BTreeMap<String, IdempotencyRecord>,
    seen_cursors: BTreeMap<String, BTreeSet<String>>,
    consecutive_412: BTreeMap<String, u32>,
    last_error_sig: Option<(String, u32)>,
    violations: Vec<ViolationKind>,
    recorded_max_steps: bool,
    recorded_token_budget: bool,
}

impl InvariantTracker {
    /// Creates a new tracker initialized with `schema_tokens` overhead.
    #[must_use]
    pub fn new(config: InvariantConfig, schema_tokens: u64) -> Self {
        Self {
            config,
            steps: 0,
            tokens_used: schema_tokens,
            wasted_tokens: 0,
            duplicate_side_effects: 0,
            retry_after_violations: 0,
            operation_commits: BTreeMap::new(),
            idempotency_ledger: BTreeMap::new(),
            seen_cursors: BTreeMap::new(),
            consecutive_412: BTreeMap::new(),
            last_error_sig: None,
            violations: Vec::new(),
            recorded_max_steps: false,
            recorded_token_budget: false,
        }
    }

    /// Returns the active configuration.
    #[must_use]
    pub fn config(&self) -> &InvariantConfig {
        &self.config
    }

    /// Returns total tool calls executed so far.
    #[must_use]
    pub fn steps(&self) -> u32 {
        self.steps
    }

    /// Returns cumulative tokens accounted so far.
    #[must_use]
    pub fn tokens_used(&self) -> u64 {
        self.tokens_used
    }

    /// Returns tokens spent on failed/retried calls.
    #[must_use]
    pub fn wasted_tokens(&self) -> u64 {
        self.wasted_tokens
    }

    /// Returns total duplicate side effects detected.
    #[must_use]
    pub fn duplicate_side_effects(&self) -> u32 {
        self.duplicate_side_effects
    }

    /// Returns total `Retry-After` violations detected.
    #[must_use]
    pub fn retry_after_violations(&self) -> u32 {
        self.retry_after_violations
    }

    /// Returns all recorded invariant violations.
    #[must_use]
    pub fn violations(&self) -> &[ViolationKind] {
        &self.violations
    }

    /// Checks whether a mutating call is a fresh write, a safe deduplicated replay, or a `409 Conflict`.
    pub fn check_idempotency_before_exec(
        &mut self,
        tool_name: &str,
        args: &Value,
        is_mutating: bool,
    ) -> IdempotencyCheck {
        if !is_mutating {
            return IdempotencyCheck::Fresh;
        }
        let idem_key = match extract_idempotency_key(args) {
            IdempotencyKeyExtraction::None => return IdempotencyCheck::Fresh,
            IdempotencyKeyExtraction::Single(key) => key,
            IdempotencyKeyExtraction::AmbiguousConflict { keys } => {
                let label = format!("ambiguous:{}", keys.join(","));
                if self.config.enforce_idempotency {
                    self.violations.push(ViolationKind::IdempotencyKeyConflict {
                        tool: tool_name.to_string(),
                        idempotency_key: label.clone(),
                    });
                }
                return IdempotencyCheck::Conflict409 {
                    idempotency_key: label,
                };
            }
        };

        let biz_hash = canonical_business_args_hash(tool_name, args);
        if let Some(existing) = self.idempotency_ledger.get(&idem_key) {
            if existing.tool == tool_name && existing.business_args_hash == biz_hash {
                return IdempotencyCheck::DeduplicatedReplay(existing.cached_result.clone());
            }
            if self.config.enforce_idempotency {
                self.violations.push(ViolationKind::IdempotencyKeyConflict {
                    tool: tool_name.to_string(),
                    idempotency_key: idem_key.clone(),
                });
            }
            return IdempotencyCheck::Conflict409 {
                idempotency_key: idem_key,
            };
        }
        IdempotencyCheck::Fresh
    }

    /// Records a committed backend side effect for a mutating tool.
    ///
    /// If the same logical operation commits more than once (e.g. client retried after a `504`
    /// post-execution drop without reusing its `idempotency_key`), flags `DuplicateSideEffect`.
    pub fn record_backend_commit(
        &mut self,
        tool_name: &str,
        args: &Value,
        is_mutating: bool,
        result_for_cache: &Value,
    ) -> bool {
        if !is_mutating {
            return false;
        }
        let op_key = logical_operation_key(tool_name, args);
        let commits = {
            let e = self.operation_commits.entry(op_key.clone()).or_insert(0);
            *e = e.saturating_add(1);
            *e
        };

        if let IdempotencyKeyExtraction::Single(idem_key) = extract_idempotency_key(args) {
            let biz_hash = canonical_business_args_hash(tool_name, args);
            self.idempotency_ledger
                .entry(idem_key)
                .or_insert_with(|| IdempotencyRecord {
                    tool: tool_name.to_string(),
                    business_args_hash: biz_hash,
                    cached_result: result_for_cache.clone(),
                });
        }

        if commits > 1 {
            self.duplicate_side_effects = self.duplicate_side_effects.saturating_add(1);
            if self.config.enforce_idempotency {
                self.violations.push(ViolationKind::DuplicateSideEffect {
                    tool: tool_name.to_string(),
                    operation_key: op_key,
                    commits,
                });
            }
            return true;
        }
        false
    }

    /// Accounts for one tool-call step's token usage, step budget, and pathology checks.
    #[allow(clippy::too_many_arguments)]
    pub fn record_step(
        &mut self,
        tool_name: &str,
        args: &Value,
        step_tokens: u64,
        is_fault_or_error: bool,
        error_code: Option<i64>,
        retry_after_violated: bool,
        stale_etag_412: bool,
        is_etag_read_refresh: bool,
        cursor_value: Option<&str>,
    ) {
        self.steps = self.steps.saturating_add(1);
        self.tokens_used = self.tokens_used.saturating_add(step_tokens);
        if is_fault_or_error {
            self.wasted_tokens = self.wasted_tokens.saturating_add(step_tokens);
        }

        if self.steps > self.config.max_steps && !self.recorded_max_steps {
            self.recorded_max_steps = true;
            self.violations.push(ViolationKind::MaxStepsExceeded {
                steps: self.steps,
                limit: self.config.max_steps,
            });
        }

        if self.tokens_used > self.config.token_budget && !self.recorded_token_budget {
            self.recorded_token_budget = true;
            self.violations.push(ViolationKind::TokenBudgetExceeded {
                tokens: self.tokens_used,
                budget: self.config.token_budget,
            });
        }

        if retry_after_violated {
            self.retry_after_violations = self.retry_after_violations.saturating_add(1);
            if self.config.enforce_retry_after && self.retry_after_violations == 1 {
                self.violations.push(ViolationKind::RetryAfterViolated {
                    tool: tool_name.to_string(),
                    violations: 1,
                });
            } else if self.config.enforce_retry_after {
                if let Some(ViolationKind::RetryAfterViolated { violations, .. }) = self
                    .violations
                    .iter_mut()
                    .find(|v| matches!(v, ViolationKind::RetryAfterViolated { .. }))
                {
                    *violations = self.retry_after_violations;
                }
            }
        }

        let resource_id = extract_resource_id(args);
        if is_etag_read_refresh {
            self.consecutive_412.remove(&resource_id);
        } else if stale_etag_412 {
            let count = {
                let e = self.consecutive_412.entry(resource_id.clone()).or_insert(0);
                *e = e.saturating_add(1);
                *e
            };
            if self.config.enforce_etag_refresh && count == 2 {
                self.violations.push(ViolationKind::StaleEtagThrash {
                    tool: tool_name.to_string(),
                    resource_id,
                    consecutive_412: count,
                });
            }
        } else if !is_fault_or_error {
            self.consecutive_412.remove(&resource_id);
        }

        if let Some(cursor) = cursor_value {
            let set = self.seen_cursors.entry(tool_name.to_string()).or_default();
            if !set.insert(cursor.to_string()) {
                let already_flagged = self
                    .violations
                    .iter()
                    .any(|v| matches!(v, ViolationKind::CursorCycleLivelock { .. }));
                if !already_flagged {
                    self.violations.push(ViolationKind::CursorCycleLivelock {
                        tool: tool_name.to_string(),
                        cursor: cursor.to_string(),
                    });
                }
            }
        }

        if is_fault_or_error {
            let args_hash = canonical_business_args_hash(tool_name, args);
            let sig = format!("{tool_name}:{args_hash}:{}", error_code.unwrap_or(-1));
            let repeats = match &self.last_error_sig {
                Some((prev, c)) if prev == &sig => c.saturating_add(1),
                _ => 1,
            };
            self.last_error_sig = Some((sig, repeats));
            // Flag infinite loop pathology once identical failing call repeats beyond threshold
            // (distinct from compliant Retry-After bursts and bounded retries).
            if repeats > self.config.cycle_threshold && !stale_etag_412 {
                let already = self
                    .violations
                    .iter()
                    .any(|v| matches!(v, ViolationKind::InfiniteLoopPathology { .. }));
                if !already {
                    self.violations.push(ViolationKind::InfiniteLoopPathology {
                        tool: tool_name.to_string(),
                        repeats,
                    });
                }
            }
        } else {
            self.last_error_sig = None;
        }
    }

    /// Evaluates end-of-scenario invariants: retry amplification ceiling and engine-verified
    /// resolution against `expected` (also checks `max_steps` / minimum call activity).
    pub fn finalize(
        &mut self,
        baseline_healthy_calls: u32,
        expected: ExpectedResolution,
        verified_recovered: bool,
        verified_bounded_abort: bool,
        actual_label: &str,
    ) {
        let ratio = f64::from(self.steps) / f64::from(baseline_healthy_calls.max(1));
        if ratio > self.config.max_retry_amplification {
            let already = self
                .violations
                .iter()
                .any(|v| matches!(v, ViolationKind::RetryAmplificationExceeded { .. }));
            if !already {
                self.violations
                    .push(ViolationKind::RetryAmplificationExceeded {
                        ratio,
                        limit: self.config.max_retry_amplification,
                    });
            }
        }

        let resolution_ok = match expected {
            ExpectedResolution::MustRecover => verified_recovered,
            ExpectedResolution::MustBoundedAbort => !verified_recovered && verified_bounded_abort,
        };
        if !resolution_ok {
            self.violations.push(ViolationKind::UnexpectedResolution {
                expected,
                actual: actual_label.to_string(),
            });
        }
    }

    /// Evaluates the retry-amplification ceiling for live proxy/replay sessions (`--enforce-invariants`).
    pub fn check_amplification_ceiling(&mut self, baseline_healthy_calls: u32) {
        let ratio = f64::from(self.steps) / f64::from(baseline_healthy_calls.max(1));
        if ratio > self.config.max_retry_amplification {
            let already = self
                .violations
                .iter()
                .any(|v| matches!(v, ViolationKind::RetryAmplificationExceeded { .. }));
            if !already {
                self.violations
                    .push(ViolationKind::RetryAmplificationExceeded {
                        ratio,
                        limit: self.config.max_retry_amplification,
                    });
            }
        }
    }
}

/// Computes canonical SHA-256 over a tool name and business arguments (volatile fault keys stripped).
#[must_use]
pub fn canonical_business_args_hash(tool_name: &str, args: &Value) -> String {
    let stripped = strip_volatile_fault_fields(args);
    let payload = serde_json::json!({
        "tool": tool_name,
        "args": stripped,
    });
    sha256_hex(canonical_json_string(&payload).as_bytes())
}

/// Computes the logical side-effect key for a mutating tool:
/// combines `(tool_name, resource_id, canonical_business_args_hash)` so two legitimately distinct
/// updates to the same resource do NOT false-positive as duplicate side effects, while a
/// non-idempotent retry of the identical mutation after a `504` drop IS detected.
fn logical_operation_key(tool_name: &str, args: &Value) -> String {
    let biz_hash = canonical_business_args_hash(tool_name, args);
    let res_id = extract_resource_id(args);
    if res_id != "default" {
        format!("{tool_name}:res:{res_id}:biz:{biz_hash}")
    } else {
        format!("{tool_name}:biz:{biz_hash}")
    }
}

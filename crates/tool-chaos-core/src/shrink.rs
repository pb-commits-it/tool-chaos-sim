//! Semantic Cassette v1 diffing and bounded delta-debugging (`ddmin`) trace shrinking.
//!
//! Compares recorded MCP tool schemas and normalized interaction outcomes for breaking
//! drift, and minimizes long failing tool-call traces into verified 1-minimal reproducers
//! with optional minimized cassette export.

use crate::cassette::{compute_lookup_digest, Cassette, ToolDescriptor};
use crate::fault::FaultSchedule;
use crate::invariants::{InvariantConfig, ViolationKind};
use crate::metrics::SessionReport;
use crate::protocol::{canonical_json_string, sha256_hex, JsonRpcId};
use crate::session::ChaosSession;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::path::Path;
use thiserror::Error;

/// Maximum trace length accepted by [`shrink_trace`].
pub const MAX_SHRINK_TRACE_LEN: usize = 2_048;
/// Maximum evaluation budget accepted by [`ShrinkConfig::max_evaluations`].
pub const MAX_SHRINK_EVALUATIONS: usize = 10_000;
/// Maximum byte length allowed when loading trace or schedule inputs from disk (`4 MiB`).
pub const MAX_SHRINK_FILE_BYTES: usize = 4 * 1024 * 1024;

/// Property type change observed between two recorded tool input schemas.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PropertyTypeChange {
    /// Property name inside `inputSchema.properties`.
    pub property: String,
    /// Schema type recorded in the left cassette.
    pub left_type: String,
    /// Schema type recorded in the right cassette.
    pub right_type: String,
}

/// Structural diff for a single tool present in both cassettes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ToolSchemaDiff {
    /// Tool name.
    pub tool_name: String,
    /// True if `description` changed.
    pub description_changed: bool,
    /// True if `mutating` changed.
    pub mutating_changed: bool,
    /// Previous `mutating` flag.
    pub left_mutating: bool,
    /// New `mutating` flag.
    pub right_mutating: bool,
    /// True if `supports_etag` changed.
    pub supports_etag_changed: bool,
    /// True if `paginated` changed.
    pub paginated_changed: bool,
    /// Required fields added in the right cassette (breaking).
    pub added_required_fields: Vec<String>,
    /// Required fields removed in the right cassette.
    pub removed_required_fields: Vec<String>,
    /// Properties added in the right cassette.
    pub added_properties: Vec<String>,
    /// Properties removed in the right cassette (breaking).
    pub removed_properties: Vec<String>,
    /// Property type changes between left and right cassettes (breaking).
    pub type_changes: Vec<PropertyTypeChange>,
    /// True if any change is classified as breaking (added required field, removed property,
    /// property type change, or flipping `mutating` from `false` to `true`).
    pub breaking: bool,
}

/// Outcome change for an interaction with the same normalized `lookup_digest`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InteractionOutcomeChange {
    /// Normalized lookup digest shared by left and right interactions.
    pub lookup_digest: String,
    /// JSON-RPC method name.
    pub method: String,
    /// Optional tool name when `method == "tools/call"`.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tool_name: Option<String>,
    /// True if the left interaction recorded an error.
    pub left_is_error: bool,
    /// True if the right interaction recorded an error.
    pub right_is_error: bool,
}

/// Semantic structural diff between two Cassette v1 snapshots.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CassetteDiff {
    /// Canonical `tools_schema_sha256` from the left cassette.
    pub left_schema_sha256: String,
    /// Canonical `tools_schema_sha256` from the right cassette.
    pub right_schema_sha256: String,
    /// True if canonical schema digests differ.
    pub schema_changed: bool,
    /// Tool names added in the right cassette.
    pub added_tools: Vec<String>,
    /// Tool names removed in the right cassette (each counted as breaking).
    pub removed_tools: Vec<String>,
    /// Per-tool diffs for tools present in both cassettes whose schema or metadata changed.
    pub modified_tools: Vec<ToolSchemaDiff>,
    /// Interaction `lookup_digest`s present only in the right cassette.
    pub added_interactions: Vec<String>,
    /// Interaction `lookup_digest`s present only in the left cassette.
    pub removed_interactions: Vec<String>,
    /// Interactions present in both cassettes whose recorded result or error changed.
    pub changed_outcomes: Vec<InteractionOutcomeChange>,
    /// Total count of breaking changes (`removed_tools.len()` plus breaking `modified_tools`).
    pub breaking_change_count: usize,
}

/// Computes a deterministic semantic diff between `left` and `right` cassettes.
#[must_use]
pub fn diff_cassettes(left: &Cassette, right: &Cassette) -> CassetteDiff {
    let left_tools: BTreeMap<&str, &ToolDescriptor> =
        left.tools.iter().map(|t| (t.name.as_str(), t)).collect();
    let right_tools: BTreeMap<&str, &ToolDescriptor> =
        right.tools.iter().map(|t| (t.name.as_str(), t)).collect();

    let added_tools: Vec<String> = right_tools
        .keys()
        .filter(|name| !left_tools.contains_key(*name))
        .map(|s| (*s).to_string())
        .collect();

    let removed_tools: Vec<String> = left_tools
        .keys()
        .filter(|name| !right_tools.contains_key(*name))
        .map(|s| (*s).to_string())
        .collect();

    let mut modified_tools = Vec::new();
    for (name, ltool) in &left_tools {
        let Some(rtool) = right_tools.get(name) else {
            continue;
        };
        if let Some(diff) = diff_tool_descriptor(ltool, rtool) {
            modified_tools.push(diff);
        }
    }

    let mut left_interactions: BTreeMap<&str, &crate::cassette::CassetteInteraction> =
        BTreeMap::new();
    for inter in &left.interactions {
        left_interactions
            .entry(inter.lookup_digest.as_str())
            .or_insert(inter);
    }
    let mut right_interactions: BTreeMap<&str, &crate::cassette::CassetteInteraction> =
        BTreeMap::new();
    for inter in &right.interactions {
        right_interactions
            .entry(inter.lookup_digest.as_str())
            .or_insert(inter);
    }

    let added_interactions: Vec<String> = right_interactions
        .keys()
        .filter(|d| !left_interactions.contains_key(*d))
        .map(|s| (*s).to_string())
        .collect();
    let removed_interactions: Vec<String> = left_interactions
        .keys()
        .filter(|d| !right_interactions.contains_key(*d))
        .map(|s| (*s).to_string())
        .collect();

    let mut changed_outcomes = Vec::new();
    for (digest, linter) in &left_interactions {
        let Some(rinter) = right_interactions.get(digest) else {
            continue;
        };
        let left_res = linter.result.as_ref().map(canonical_json_string);
        let right_res = rinter.result.as_ref().map(canonical_json_string);
        if left_res != right_res || linter.error != rinter.error {
            changed_outcomes.push(InteractionOutcomeChange {
                lookup_digest: (*digest).to_string(),
                method: rinter.method.clone(),
                tool_name: rinter.tool_name.clone(),
                left_is_error: linter.error.is_some(),
                right_is_error: rinter.error.is_some(),
            });
        }
    }

    let breaking_modified = modified_tools.iter().filter(|m| m.breaking).count();
    let breaking_change_count = removed_tools.len().saturating_add(breaking_modified);

    CassetteDiff {
        left_schema_sha256: left.tools_schema_sha256.clone(),
        right_schema_sha256: right.tools_schema_sha256.clone(),
        schema_changed: left.tools_schema_sha256 != right.tools_schema_sha256,
        added_tools,
        removed_tools,
        modified_tools,
        added_interactions,
        removed_interactions,
        changed_outcomes,
        breaking_change_count,
    }
}

fn diff_tool_descriptor(left: &ToolDescriptor, right: &ToolDescriptor) -> Option<ToolSchemaDiff> {
    let description_changed = left.description != right.description;
    let mutating_changed = left.mutating != right.mutating;
    let supports_etag_changed = left.supports_etag != right.supports_etag;
    let paginated_changed = left.paginated != right.paginated;

    let left_req = extract_required_set(&left.input_schema);
    let right_req = extract_required_set(&right.input_schema);
    let added_required_fields: Vec<String> = right_req.difference(&left_req).cloned().collect();
    let removed_required_fields: Vec<String> = left_req.difference(&right_req).cloned().collect();

    let left_props = extract_property_types(&left.input_schema);
    let right_props = extract_property_types(&right.input_schema);

    let added_properties: Vec<String> = right_props
        .keys()
        .filter(|k| !left_props.contains_key(*k))
        .cloned()
        .collect();
    let removed_properties: Vec<String> = left_props
        .keys()
        .filter(|k| !right_props.contains_key(*k))
        .cloned()
        .collect();

    let mut type_changes = Vec::new();
    for (prop, ltype) in &left_props {
        if let Some(rtype) = right_props.get(prop) {
            if ltype != rtype {
                type_changes.push(PropertyTypeChange {
                    property: prop.clone(),
                    left_type: ltype.clone(),
                    right_type: rtype.clone(),
                });
            }
        }
    }

    let schema_raw_changed =
        canonical_json_string(&left.input_schema) != canonical_json_string(&right.input_schema);
    if !description_changed
        && !mutating_changed
        && !supports_etag_changed
        && !paginated_changed
        && added_required_fields.is_empty()
        && removed_required_fields.is_empty()
        && added_properties.is_empty()
        && removed_properties.is_empty()
        && type_changes.is_empty()
        && !schema_raw_changed
    {
        return None;
    }

    let breaking = !added_required_fields.is_empty()
        || !removed_properties.is_empty()
        || !type_changes.is_empty()
        || (!left.mutating && right.mutating);

    Some(ToolSchemaDiff {
        tool_name: left.name.clone(),
        description_changed,
        mutating_changed,
        left_mutating: left.mutating,
        right_mutating: right.mutating,
        supports_etag_changed,
        paginated_changed,
        added_required_fields,
        removed_required_fields,
        added_properties,
        removed_properties,
        type_changes,
        breaking,
    })
}

fn extract_required_set(schema: &Value) -> BTreeSet<String> {
    schema
        .get("required")
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(|v| v.as_str().map(ToOwned::to_owned))
                .collect()
        })
        .unwrap_or_default()
}

fn extract_property_types(schema: &Value) -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    if let Some(props) = schema.get("properties").and_then(Value::as_object) {
        for (name, prop_schema) in props {
            let ty = prop_schema
                .get("type")
                .and_then(Value::as_str)
                .unwrap_or("any")
                .to_string();
            out.insert(name.clone(), ty);
        }
    }
    out
}

/// Single deterministic tool call entry inside a replayable trace.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TraceCall {
    /// Original JSON-RPC correlation identifier preserved verbatim during shrinking.
    pub id: JsonRpcId,
    /// Tool name passed to `ChaosSession::call_tool`.
    pub tool: String,
    /// JSON tool arguments.
    #[serde(default)]
    pub args: Value,
    /// Deterministic virtual timestamp in milliseconds preserved verbatim during shrinking.
    #[serde(default)]
    pub now_ms: u64,
}

/// Extracts a replayable `tools/call` trace from a recorded [`Cassette`].
#[must_use]
pub fn trace_from_cassette(cassette: &Cassette, step_ms: u64) -> Vec<TraceCall> {
    cassette
        .interactions
        .iter()
        .filter(|i| i.method == "tools/call")
        .enumerate()
        .filter_map(|(idx, inter)| {
            let tool = inter.tool_name.clone()?;
            Some(TraceCall {
                id: JsonRpcId::Number(i64::try_from(idx + 1).unwrap_or(i64::MAX)),
                tool,
                args: inter.params.clone(),
                now_ms: (idx as u64).saturating_mul(step_ms),
            })
        })
        .collect()
}

/// Failure predicate preserved during delta debugging.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ShrinkPredicate {
    /// Preserves any failing session (`!report.passed`).
    AnyViolation,
    /// Preserves the presence of a specific snake-case [`ViolationKind`] tag.
    SpecificViolationKind {
        /// Exact snake-case tag matching [`violation_kind_tag`].
        kind_tag: String,
    },
    /// Locks onto the exact sorted set of unique violation tags observed on the unshrunk input
    /// trace so minimization cannot silently drift to a different failure mode.
    SameViolationSignature,
}

impl ShrinkPredicate {
    /// Parses a CLI/Python predicate string (`"any"`, `"same-signature"`, or a snake-case tag).
    #[must_use]
    pub fn parse(raw: &str) -> Self {
        match raw.trim() {
            "any" | "any_violation" => Self::AnyViolation,
            "same-signature" | "same_signature" | "same_violation_signature" => {
                Self::SameViolationSignature
            }
            other => Self::SpecificViolationKind {
                kind_tag: other.to_string(),
            },
        }
    }
}

/// Configuration controlling bounded `ddmin` trace minimization.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShrinkConfig {
    /// Deterministic PRNG seed passed to every fresh [`ChaosSession`].
    pub seed: u64,
    /// Failure predicate preserved during shrinking.
    pub predicate: ShrinkPredicate,
    /// Unified evaluation budget covering the initial check, all `ddmin` candidates, and
    /// every single-deletion check in the 1-minimality verification pass (`1..=10_000`).
    pub max_evaluations: usize,
    /// Invariant thresholds applied to each candidate replay.
    pub invariants: InvariantConfig,
    /// Baseline healthy call count passed to each fresh [`ChaosSession`].
    pub baseline_healthy_calls: u32,
}

impl Default for ShrinkConfig {
    fn default() -> Self {
        Self {
            seed: 42,
            predicate: ShrinkPredicate::SameViolationSignature,
            max_evaluations: 500,
            invariants: InvariantConfig::default(),
            baseline_healthy_calls: 1,
        }
    }
}

/// Errors returned by [`shrink_trace`] and bounded trace/schedule loaders.
#[derive(Debug, Error)]
pub enum ShrinkError {
    /// Filesystem I/O failure.
    #[error("shrink I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON parsing or serialization error.
    #[error("shrink JSON error: {0}")]
    Json(#[from] serde_json::Error),
    /// Input file exceeded [`MAX_SHRINK_FILE_BYTES`].
    #[error("input file exceeds maximum size of {max_bytes} bytes")]
    FileTooLarge {
        /// Maximum allowed byte length.
        max_bytes: usize,
    },
    /// Input trace was empty.
    #[error("trace cannot be empty")]
    EmptyTrace,
    /// Input trace exceeded [`MAX_SHRINK_TRACE_LEN`].
    #[error("trace length {len} exceeds maximum {max}")]
    TraceTooLong {
        /// Input length.
        len: usize,
        /// Configured ceiling.
        max: usize,
    },
    /// Requested `max_evaluations` was `0` or exceeded [`MAX_SHRINK_EVALUATIONS`].
    #[error("max_evaluations {value} out of bounds (expected 1..={max})")]
    InvalidMaxEvaluations {
        /// Requested budget.
        value: usize,
        /// Configured ceiling.
        max: usize,
    },
    /// Full input trace did not satisfy the requested failure predicate (fail-closed).
    #[error("original trace did not satisfy the shrink failure predicate")]
    OriginalDidNotFail,
}

/// Structured result emitted by [`shrink_trace`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ShrinkResult {
    /// Number of calls in the original input trace.
    pub original_len: usize,
    /// Number of calls in `minimal_sequence`.
    pub minimized_len: usize,
    /// Percentage reduction `100.0 * (original_len - minimized_len) / original_len`.
    pub reduction_ratio_pct: f64,
    /// Total distinct candidate replays executed (across initial check, `ddmin`, and 1-minimality).
    pub evaluations: usize,
    /// `true` iff a needed evaluation was skipped because `max_evaluations` was reached.
    pub budget_exhausted: bool,
    /// `true` iff `budget_exhausted == false` AND every single-element deletion on
    /// `minimal_sequence` was evaluated and did not satisfy the failure predicate.
    pub is_1_minimal: bool,
    /// Sorted unique snake-case violation tags preserved on `minimal_sequence`.
    pub preserved_violations: Vec<String>,
    /// Order-preserving minimized subsequence retaining exact original `id` and `now_ms`.
    pub minimal_sequence: Vec<TraceCall>,
    /// Session report recorded for the unshrunk input trace.
    pub initial_report: SessionReport,
    /// Session report recorded for `minimal_sequence` (reproducible byte-identically on fresh replay).
    pub minimal_report: SessionReport,
    /// Canonical SHA-256 hex digest of this shrink result.
    pub deterministic_sha256: String,
}

impl ShrinkResult {
    /// Computes canonical SHA-256 digest over this shrink result.
    #[must_use]
    pub fn compute_deterministic_sha256(&self) -> String {
        let mut clone = self.clone();
        clone.deterministic_sha256.clear();
        let val = serde_json::to_value(&clone).unwrap_or(Value::Null);
        sha256_hex(canonical_json_string(&val).as_bytes())
    }
}

/// Returns the canonical serde snake-case tag for a [`ViolationKind`].
#[must_use]
pub const fn violation_kind_tag(v: &ViolationKind) -> &'static str {
    match v {
        ViolationKind::MaxStepsExceeded { .. } => "max_steps_exceeded",
        ViolationKind::TokenBudgetExceeded { .. } => "token_budget_exceeded",
        ViolationKind::DuplicateSideEffect { .. } => "duplicate_side_effect",
        ViolationKind::IdempotencyKeyConflict { .. } => "idempotency_key_conflict",
        ViolationKind::RetryAfterViolated { .. } => "retry_after_violated",
        ViolationKind::CursorCycleLivelock { .. } => "cursor_cycle_livelock",
        ViolationKind::StaleEtagThrash { .. } => "stale_etag_thrash",
        ViolationKind::InfiniteLoopPathology { .. } => "infinite_loop_pathology",
        ViolationKind::RetryAmplificationExceeded { .. } => "retry_amplification_exceeded",
        ViolationKind::UnexpectedResolution { .. } => "unexpected_resolution",
    }
}

/// Loads a bounded JSON file (`<= 4 MiB`) and deserializes it via `serde_json`.
pub fn load_bounded_json<T: for<'de> Deserialize<'de>>(path: &Path) -> Result<T, ShrinkError> {
    let file = std::fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take((MAX_SHRINK_FILE_BYTES as u64).saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_SHRINK_FILE_BYTES {
        return Err(ShrinkError::FileTooLarge {
            max_bytes: MAX_SHRINK_FILE_BYTES,
        });
    }
    let parsed: T = serde_json::from_slice(&buf)?;
    Ok(parsed)
}

/// Replays `trace` from a brand-new [`ChaosSession`] and returns its [`SessionReport`].
#[must_use]
pub fn replay_trace(
    cassette: &Cassette,
    schedule: &FaultSchedule,
    trace: &[TraceCall],
    seed: u64,
    invariants: &InvariantConfig,
    baseline_healthy_calls: u32,
) -> SessionReport {
    let mut session = ChaosSession::new(
        cassette.clone(),
        schedule.clone(),
        seed,
        invariants.clone(),
        baseline_healthy_calls.max(1),
    );
    for call in trace {
        let _ = session.call_tool(call.id.clone(), &call.tool, &call.args, call.now_ms);
    }
    session.build_session_report()
}

fn violation_signature(report: &SessionReport) -> Vec<String> {
    let set: BTreeSet<String> = report
        .violations
        .iter()
        .map(|v| violation_kind_tag(v).to_string())
        .collect();
    set.into_iter().collect()
}

fn report_matches_predicate(
    report: &SessionReport,
    predicate: &ShrinkPredicate,
    locked_signature: &[String],
) -> bool {
    match predicate {
        ShrinkPredicate::AnyViolation => !report.passed,
        ShrinkPredicate::SpecificViolationKind { kind_tag } => report
            .violations
            .iter()
            .any(|v| violation_kind_tag(v) == kind_tag.as_str()),
        ShrinkPredicate::SameViolationSignature => {
            !locked_signature.is_empty() && violation_signature(report) == locked_signature
        }
    }
}

struct EvalBudget<'a> {
    cassette: &'a Cassette,
    schedule: &'a FaultSchedule,
    trace: &'a [TraceCall],
    config: &'a ShrinkConfig,
    locked_signature: Vec<String>,
    evaluations: usize,
    budget_exhausted: bool,
    memo: BTreeMap<Vec<usize>, bool>,
}

impl EvalBudget<'_> {
    fn eval(&mut self, indices: &[usize]) -> Option<(bool, Option<SessionReport>)> {
        if let Some(&cached) = self.memo.get(indices) {
            return Some((cached, None));
        }
        if self.evaluations >= self.config.max_evaluations {
            self.budget_exhausted = true;
            return None;
        }
        self.evaluations += 1;
        let subseq: Vec<TraceCall> = indices.iter().map(|&i| self.trace[i].clone()).collect();
        let report = replay_trace(
            self.cassette,
            self.schedule,
            &subseq,
            self.config.seed,
            &self.config.invariants,
            self.config.baseline_healthy_calls,
        );
        let matched =
            report_matches_predicate(&report, &self.config.predicate, &self.locked_signature);
        self.memo.insert(indices.to_vec(), matched);
        Some((matched, Some(report)))
    }
}

/// Minimizes a failing tool-call trace using deterministic delta debugging (`ddmin`) followed by
/// an explicit 1-minimality verification pass under a unified `max_evaluations` budget.
///
/// # Non-Monotonicity Note
/// Because [`crate::fault::FaultMachine`] maintains stateful per-tool attempt counters,
/// `Retry-After` deadlines, ETag version bumps, and pagination cursors, failure predicates are
/// generally non-monotonic. Accordingly, `ddmin` plus the single-deletion pass guarantees
/// **1-minimality** (a local minimum where removing any single call clears the predicate) when
/// `budget_exhausted == false`, rather than necessarily global minimum cardinality.
pub fn shrink_trace(
    cassette: &Cassette,
    schedule: &FaultSchedule,
    trace: &[TraceCall],
    config: &ShrinkConfig,
) -> Result<ShrinkResult, ShrinkError> {
    if trace.is_empty() {
        return Err(ShrinkError::EmptyTrace);
    }
    if trace.len() > MAX_SHRINK_TRACE_LEN {
        return Err(ShrinkError::TraceTooLong {
            len: trace.len(),
            max: MAX_SHRINK_TRACE_LEN,
        });
    }
    if config.max_evaluations == 0 || config.max_evaluations > MAX_SHRINK_EVALUATIONS {
        return Err(ShrinkError::InvalidMaxEvaluations {
            value: config.max_evaluations,
            max: MAX_SHRINK_EVALUATIONS,
        });
    }

    // Step 0: evaluate full input trace (1 evaluation from unified budget).
    let initial_report = replay_trace(
        cassette,
        schedule,
        trace,
        config.seed,
        &config.invariants,
        config.baseline_healthy_calls,
    );
    let locked_signature = violation_signature(&initial_report);
    if !report_matches_predicate(&initial_report, &config.predicate, &locked_signature) {
        return Err(ShrinkError::OriginalDidNotFail);
    }

    let full_indices: Vec<usize> = (0..trace.len()).collect();
    let mut memo = BTreeMap::new();
    memo.insert(full_indices.clone(), true);

    let mut budget = EvalBudget {
        cassette,
        schedule,
        trace,
        config,
        locked_signature,
        evaluations: 1,
        budget_exhausted: false,
        memo,
    };

    let mut current = full_indices;
    let mut best_report = initial_report.clone();
    let mut granularity = 2usize;

    // Step 1: Zeller ddmin reduction loop
    while current.len() >= 2 && !budget.budget_exhausted {
        let n = current.len();
        let chunks = partition_indices(&current, granularity.min(n));
        let mut reduced = false;

        // Try each chunk alone
        for chunk in &chunks {
            if chunk.len() >= n {
                continue;
            }
            match budget.eval(chunk) {
                None => break,
                Some((true, maybe_rep)) => {
                    current = chunk.clone();
                    if let Some(rep) = maybe_rep {
                        best_report = rep;
                    }
                    granularity = 2;
                    reduced = true;
                    break;
                }
                Some((false, _)) => {}
            }
        }
        if reduced || budget.budget_exhausted {
            continue;
        }

        // Try each complement (current \ chunk)
        for chunk in &chunks {
            let chunk_set: BTreeSet<usize> = chunk.iter().copied().collect();
            let comp: Vec<usize> = current
                .iter()
                .copied()
                .filter(|idx| !chunk_set.contains(idx))
                .collect();
            if comp.is_empty() || comp.len() >= n {
                continue;
            }
            match budget.eval(&comp) {
                None => break,
                Some((true, maybe_rep)) => {
                    current = comp;
                    if let Some(rep) = maybe_rep {
                        best_report = rep;
                    }
                    granularity = granularity.saturating_sub(1).max(2);
                    reduced = true;
                    break;
                }
                Some((false, _)) => {}
            }
        }
        if reduced || budget.budget_exhausted {
            continue;
        }

        if granularity < n {
            granularity = granularity.saturating_mul(2).min(n);
        } else {
            break;
        }
    }

    // Step 2: Explicit 1-minimality verification pass under the exact same unified budget.
    let mut is_1_minimal = false;
    while !budget.budget_exhausted {
        if current.is_empty() {
            is_1_minimal = true;
            break;
        }
        let mut shrunk_one = false;
        for pos in 0..current.len() {
            let mut cand = Vec::with_capacity(current.len() - 1);
            cand.extend_from_slice(&current[..pos]);
            cand.extend_from_slice(&current[pos + 1..]);
            match budget.eval(&cand) {
                None => {
                    is_1_minimal = false;
                    break;
                }
                Some((true, maybe_rep)) => {
                    current = cand;
                    if let Some(rep) = maybe_rep {
                        best_report = rep;
                    }
                    shrunk_one = true;
                    break;
                }
                Some((false, _)) => {}
            }
        }
        if budget.budget_exhausted {
            is_1_minimal = false;
            break;
        }
        if !shrunk_one {
            is_1_minimal = true;
            break;
        }
    }

    let minimal_sequence: Vec<TraceCall> = current.iter().map(|&i| trace[i].clone()).collect();
    let minimal_report = if current.len() == trace.len() {
        initial_report.clone()
    } else {
        replay_trace(
            cassette,
            schedule,
            &minimal_sequence,
            config.seed,
            &config.invariants,
            config.baseline_healthy_calls,
        )
    };
    let _ = best_report;
    let preserved_violations = violation_signature(&minimal_report);

    let original_len = trace.len();
    let minimized_len = minimal_sequence.len();
    let reduction_ratio_pct =
        (((original_len.saturating_sub(minimized_len)) as f64 / original_len as f64) * 10_000.0)
            .round()
            / 100.0;

    let mut result = ShrinkResult {
        original_len,
        minimized_len,
        reduction_ratio_pct,
        evaluations: budget.evaluations,
        budget_exhausted: budget.budget_exhausted,
        is_1_minimal,
        preserved_violations,
        minimal_sequence,
        initial_report,
        minimal_report,
        deterministic_sha256: String::new(),
    };
    result.deterministic_sha256 = result.compute_deterministic_sha256();
    Ok(result)
}

fn partition_indices(items: &[usize], granularity: usize) -> Vec<Vec<usize>> {
    let n = items.len();
    let k = granularity.clamp(1, n.max(1));
    let base = n / k;
    let rem = n % k;
    let mut chunks = Vec::with_capacity(k);
    let mut offset = 0usize;
    for i in 0..k {
        let len = base + usize::from(i < rem);
        if len > 0 {
            chunks.push(items[offset..offset + len].to_vec());
            offset += len;
        }
    }
    chunks
}

/// Builds a minimized [`Cassette`] preserving `schema_version`, `transport`,
/// `initialize_result`, `tools`, and `tools_schema_sha256` verbatim while retaining ONLY the
/// recorded interactions actually resolved during replay of `minimal_sequence` (including
/// exact `lookup_digest` hits and same-tool fallbacks as resolved by [`Cassette::lookup_tool_call`]).
#[must_use]
pub fn build_minimized_cassette(cassette: &Cassette, minimal_sequence: &[TraceCall]) -> Cassette {
    build_minimized_cassette_with_methods(cassette, minimal_sequence, &[])
}

/// Variant of [`build_minimized_cassette`] that also resolves and retains any non-`tools/call`
/// JSON-RPC method interactions (exact digest or method fallback matching [`Cassette::lookup_method`]).
#[must_use]
pub fn build_minimized_cassette_with_methods(
    cassette: &Cassette,
    minimal_sequence: &[TraceCall],
    extra_methods: &[(&str, &Value)],
) -> Cassette {
    let mut resolved_indices: BTreeSet<usize> = BTreeSet::new();

    for call in minimal_sequence {
        let digest = compute_lookup_digest("tools/call", Some(&call.tool), &call.args);
        if let Some(idx) = cassette
            .interactions
            .iter()
            .position(|i| i.lookup_digest == digest)
        {
            resolved_indices.insert(idx);
        } else if let Some(fallback_idx) = cassette
            .interactions
            .iter()
            .position(|i| i.method == "tools/call" && i.tool_name.as_deref() == Some(&call.tool))
        {
            resolved_indices.insert(fallback_idx);
        }
    }

    for &(method, params) in extra_methods {
        let digest = compute_lookup_digest(method, None, params);
        if let Some(idx) = cassette
            .interactions
            .iter()
            .position(|i| i.lookup_digest == digest)
        {
            resolved_indices.insert(idx);
        } else if let Some(fallback_idx) = cassette
            .interactions
            .iter()
            .position(|i| i.method == method)
        {
            resolved_indices.insert(fallback_idx);
        }
    }

    let kept_interactions = resolved_indices
        .into_iter()
        .filter_map(|idx| cassette.interactions.get(idx).cloned())
        .collect();

    Cassette {
        schema_version: cassette.schema_version.clone(),
        transport: cassette.transport.clone(),
        initialize_result: cassette.initialize_result.clone(),
        tools: cassette.tools.clone(),
        tools_schema_sha256: cassette.tools_schema_sha256.clone(),
        interactions: kept_interactions,
    }
}

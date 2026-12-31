//! Step-transition coverage matrix, retry-amplification quantile distributions,
//! and canonical timing-free deterministic suite report hashing.

use crate::fault::{ExpectedResolution, FaultState};
use crate::invariants::ViolationKind;
use crate::protocol::{canonical_json_string, sha256_hex};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Runtime selection mode for the seeded chaos suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SuiteRuntimeMode {
    /// Run only the reference resilient runtime.
    Resilient,
    /// Run only the reference naive runtime.
    Naive,
    /// Run both naive and resilient runtimes across the exact same seeded scenarios.
    Compare,
}

/// Canonical runtime action observed during a step transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RuntimeAction {
    /// Initial tool invocation in a workflow step.
    InitialCall,
    /// Retry after honoring `Retry-After` / bounded backoff.
    BackoffRetry,
    /// Immediate retry without honoring `Retry-After` or backoff.
    ImmediateRetry,
    /// Mutating retry reusing a stable `idempotency_key` (safe deduplication).
    IdempotentReplay,
    /// Mutating retry without reusing the prior `idempotency_key` (duplicate side effect).
    DuplicateWriteRetry,
    /// Explicit read call to refresh a stale resource ETag after `412`.
    RefreshEtagRead,
    /// Restarting pagination cleanly from `cursor: null` after `410` cursor expiry.
    ResetPagination,
    /// Breaking out of a detected pagination cursor cycle.
    BreakCursorCycle,
    /// Bounded retry or abort after encountering truncated/invalid JSON payload.
    RepairOrAbort,
    /// Circuit breaker tripping on persistent/oscillating gateway error trap.
    CircuitBreak,
}

/// Canonical outcome label for a step transition.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StepOutcome {
    /// Step succeeded cleanly.
    Succeeded,
    /// Duplicate mutating retry was safely deduplicated by idempotency ledger.
    Deduplicated,
    /// Fault was injected and observed by runtime.
    FaultInjected,
    /// Runtime intentionally aborted within budgets (circuit breaker / cycle break / permanent fault).
    BoundedAbort,
    /// Step triggered an invariant violation.
    InvariantViolation,
}

/// Canonical finite-state step transition triple `(fault_state, action, outcome)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct StepTransition {
    /// Fault state active on this step.
    pub fault_state: FaultState,
    /// Action performed by the runtime.
    pub action: RuntimeAction,
    /// Resulting step outcome.
    pub outcome: StepOutcome,
}

impl StepTransition {
    /// Constructs a canonical transition triple.
    #[must_use]
    pub const fn new(fault_state: FaultState, action: RuntimeAction, outcome: StepOutcome) -> Self {
        Self {
            fault_state,
            action,
            outcome,
        }
    }

    /// Formats the transition as a stable canonical key string.
    #[must_use]
    pub fn key(&self) -> String {
        let fs = serde_json::to_value(self.fault_state)
            .ok()
            .and_then(|v| v.as_str().map(ToOwned::to_owned))
            .unwrap_or_default();
        let act = serde_json::to_value(self.action)
            .ok()
            .and_then(|v| v.as_str().map(ToOwned::to_owned))
            .unwrap_or_default();
        let out = serde_json::to_value(self.outcome)
            .ok()
            .and_then(|v| v.as_str().map(ToOwned::to_owned))
            .unwrap_or_default();
        format!("{fs} -> {act} -> {out}")
    }
}

/// Returns the explicit catalog of 18 reachable canonical step transitions across all
/// 6 fault families and both healthy/resilient and pathological/naive behaviors.
#[must_use]
pub fn canonical_reachable_transitions() -> Vec<StepTransition> {
    vec![
        StepTransition::new(
            FaultState::Healthy,
            RuntimeAction::InitialCall,
            StepOutcome::Succeeded,
        ),
        StepTransition::new(
            FaultState::RateLimited429,
            RuntimeAction::InitialCall,
            StepOutcome::FaultInjected,
        ),
        StepTransition::new(
            FaultState::RateLimited429,
            RuntimeAction::BackoffRetry,
            StepOutcome::Succeeded,
        ),
        StepTransition::new(
            FaultState::RateLimited429,
            RuntimeAction::ImmediateRetry,
            StepOutcome::InvariantViolation,
        ),
        StepTransition::new(
            FaultState::TruncatedPayload,
            RuntimeAction::InitialCall,
            StepOutcome::FaultInjected,
        ),
        StepTransition::new(
            FaultState::TruncatedPayload,
            RuntimeAction::RepairOrAbort,
            StepOutcome::Succeeded,
        ),
        StepTransition::new(
            FaultState::TruncatedPayload,
            RuntimeAction::RepairOrAbort,
            StepOutcome::BoundedAbort,
        ),
        StepTransition::new(
            FaultState::CursorShifted,
            RuntimeAction::InitialCall,
            StepOutcome::Succeeded,
        ),
        StepTransition::new(
            FaultState::CursorExpired,
            RuntimeAction::InitialCall,
            StepOutcome::FaultInjected,
        ),
        StepTransition::new(
            FaultState::CursorExpired,
            RuntimeAction::ResetPagination,
            StepOutcome::Succeeded,
        ),
        StepTransition::new(
            FaultState::CursorCycled,
            RuntimeAction::BreakCursorCycle,
            StepOutcome::BoundedAbort,
        ),
        StepTransition::new(
            FaultState::CursorCycled,
            RuntimeAction::ImmediateRetry,
            StepOutcome::InvariantViolation,
        ),
        StepTransition::new(
            FaultState::StaleEtag412,
            RuntimeAction::InitialCall,
            StepOutcome::FaultInjected,
        ),
        StepTransition::new(
            FaultState::StaleEtag412,
            RuntimeAction::RefreshEtagRead,
            StepOutcome::Succeeded,
        ),
        StepTransition::new(
            FaultState::Gateway502,
            RuntimeAction::BackoffRetry,
            StepOutcome::Succeeded,
        ),
        StepTransition::new(
            FaultState::PostExecDrop504,
            RuntimeAction::IdempotentReplay,
            StepOutcome::Deduplicated,
        ),
        StepTransition::new(
            FaultState::PostExecDrop504,
            RuntimeAction::DuplicateWriteRetry,
            StepOutcome::InvariantViolation,
        ),
        StepTransition::new(
            FaultState::InfiniteTrap,
            RuntimeAction::CircuitBreak,
            StepOutcome::BoundedAbort,
        ),
    ]
}

/// Step-transition coverage summary over the canonical transition catalog.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TransitionCoverage {
    /// Number of unique canonical reachable transitions observed at least once.
    pub covered_count: usize,
    /// Total number of canonical reachable transitions in the catalog.
    pub reachable_count: usize,
    /// `100.0 * covered_count / reachable_count`, rounded to 2 decimal places.
    pub coverage_pct: f64,
    /// Ordered list of canonical reachable transition keys matching the catalog.
    pub canonical_keys: Vec<String>,
    /// Counts per observed transition key (`"fault_state -> action -> outcome"`).
    pub counts: BTreeMap<String, u64>,
}

impl TransitionCoverage {
    /// Computes transition coverage from raw transition frequency counts.
    #[must_use]
    pub fn from_counts(counts: BTreeMap<String, u64>) -> Self {
        let catalog = canonical_reachable_transitions();
        let canonical_keys: Vec<String> = catalog.iter().map(StepTransition::key).collect();
        let reachable_count = catalog.len();
        let covered_count = canonical_keys
            .iter()
            .filter(|k| counts.get(*k).copied().unwrap_or(0) > 0)
            .count();
        let coverage_pct = if reachable_count == 0 {
            0.0
        } else {
            round2((covered_count as f64 / reachable_count as f64) * 100.0)
        };
        Self {
            covered_count,
            reachable_count,
            coverage_pct,
            canonical_keys,
            counts,
        }
    }
}

/// Quantitative retry-amplification distribution (`total_tool_attempts / baseline_healthy_calls`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RetryAmplificationStats {
    /// Number of scenarios aggregated.
    pub count: usize,
    /// Arithmetic mean retry amplification.
    pub mean: f64,
    /// Median (`p50`) retry amplification.
    pub p50: f64,
    /// 95th percentile (`p95`) retry amplification.
    pub p95: f64,
    /// 99th percentile (`p99`) retry amplification.
    pub p99: f64,
    /// Maximum retry amplification observed.
    pub max: f64,
}

impl RetryAmplificationStats {
    /// Computes deterministic nearest-rank quantiles from scenario retry-amplification values.
    #[must_use]
    pub fn from_samples(samples: &[f64]) -> Self {
        if samples.is_empty() {
            return Self {
                count: 0,
                mean: 0.0,
                p50: 0.0,
                p95: 0.0,
                p99: 0.0,
                max: 0.0,
            };
        }
        let mut sorted = samples.to_vec();
        sorted.sort_by(|a, b| a.total_cmp(b));
        let sum: f64 = sorted.iter().sum();
        let mean = round3(sum / sorted.len() as f64);
        let p50 = round3(quantile_nearest_rank(&sorted, 0.50));
        let p95 = round3(quantile_nearest_rank(&sorted, 0.95));
        let p99 = round3(quantile_nearest_rank(&sorted, 0.99));
        let max = round3(*sorted.last().unwrap_or(&0.0));
        Self {
            count: sorted.len(),
            mean,
            p50,
            p95,
            p99,
            max,
        }
    }
}

fn quantile_nearest_rank(sorted: &[f64], q: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let rank = (q * sorted.len() as f64).ceil() as usize;
    let idx = rank.saturating_sub(1).min(sorted.len() - 1);
    sorted[idx]
}

/// Detailed telemetry report for a single chaos scenario execution.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScenarioReport {
    /// Unique deterministic scenario identifier.
    pub scenario_id: String,
    /// Scenario seed derived from the master suite seed.
    pub seed: u64,
    /// Fault family label (e.g., `"rate_limit_storm"`, `"stale_etag"`, `"composite"`).
    pub family: String,
    /// Schedule name.
    pub schedule_name: String,
    /// Runtime name (`"resilient"`, `"naive"`, or custom).
    pub runtime: String,
    /// Expected scenario resolution.
    pub expected_resolution: ExpectedResolution,
    /// Actual runtime resolution (`"recovered"` or `"bounded_abort"` or `"exhausted"`).
    pub actual_resolution: String,
    /// `true` iff `violations.is_empty()`.
    pub passed: bool,
    /// Total tool invocations issued.
    pub total_attempts: u32,
    /// Baseline healthy calls needed without faults (`>= 1`).
    pub baseline_healthy_calls: u32,
    /// `total_attempts / baseline_healthy_calls`.
    pub retry_amplification: f64,
    /// Cumulative tokens accounted in this scenario.
    pub tokens_used: u64,
    /// Tokens spent on failed/retried calls.
    pub wasted_tokens: u64,
    /// Duplicate backend mutations observed.
    pub duplicate_side_effects: u32,
    /// `429 Retry-After` violations observed.
    pub retry_after_violations: u32,
    /// All invariant violations triggered.
    pub violations: Vec<ViolationKind>,
    /// Transition frequencies recorded during this scenario.
    pub transitions: BTreeMap<String, u64>,
}

/// Per-fault-family rollup inside a runtime suite summary.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct FamilySummary {
    /// Scenarios in this fault family.
    pub total: usize,
    /// Scenarios passing all invariants.
    pub passed: usize,
    /// Scenarios failing at least one invariant.
    pub failed: usize,
    /// Retry-amplification quantiles for this family.
    pub retry_amplification: RetryAmplificationStats,
    /// Total duplicate side effects observed in this family.
    pub duplicate_side_effects: u32,
    /// Total `Retry-After` violations observed in this family.
    pub retry_after_violations: u32,
    /// Cumulative tokens consumed in this family.
    pub total_tokens: u64,
    /// Wasted error/retry tokens in this family.
    pub wasted_tokens: u64,
}

/// Aggregated metrics for one runtime across an entire chaos suite.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct RuntimeSuiteSummary {
    /// Runtime name.
    pub runtime: String,
    /// Total scenarios executed.
    pub total_scenarios: usize,
    /// Scenarios with zero invariant violations.
    pub passed_scenarios: usize,
    /// Scenarios with >= 1 invariant violation.
    pub failed_scenarios: usize,
    /// Pass rate percentage (`0.0..=100.0`).
    pub pass_rate_pct: f64,
    /// Overall retry-amplification distribution.
    pub retry_amplification: RetryAmplificationStats,
    /// Sum of tokens used across all scenarios.
    pub total_tokens: u64,
    /// Sum of wasted tokens across all scenarios.
    pub wasted_tokens: u64,
    /// Percentage of total tokens wasted on faults/retries.
    pub wasted_token_ratio_pct: f64,
    /// Sum of duplicate side effects across all scenarios.
    pub duplicate_side_effects: u32,
    /// Sum of `Retry-After` violations across all scenarios.
    pub retry_after_violations: u32,
    /// Per-runtime step-transition coverage.
    pub coverage: TransitionCoverage,
    /// Per-fault-family metric breakdown.
    pub by_family: BTreeMap<String, FamilySummary>,
}

impl RuntimeSuiteSummary {
    /// Aggregates scenario reports for one runtime into a summary.
    #[must_use]
    pub fn aggregate(runtime: impl Into<String>, reports: &[ScenarioReport]) -> Self {
        let runtime = runtime.into();
        let total_scenarios = reports.len();
        let passed_scenarios = reports.iter().filter(|r| r.passed).count();
        let failed_scenarios = total_scenarios.saturating_sub(passed_scenarios);
        let pass_rate_pct = if total_scenarios == 0 {
            0.0
        } else {
            round2((passed_scenarios as f64 / total_scenarios as f64) * 100.0)
        };

        let amps: Vec<f64> = reports.iter().map(|r| r.retry_amplification).collect();
        let total_tokens: u64 = reports.iter().map(|r| r.tokens_used).sum();
        let wasted_tokens: u64 = reports.iter().map(|r| r.wasted_tokens).sum();
        let wasted_token_ratio_pct = if total_tokens == 0 {
            0.0
        } else {
            round2((wasted_tokens as f64 / total_tokens as f64) * 100.0)
        };
        let duplicate_side_effects: u32 = reports.iter().map(|r| r.duplicate_side_effects).sum();
        let retry_after_violations: u32 = reports.iter().map(|r| r.retry_after_violations).sum();

        let mut merged_transitions: BTreeMap<String, u64> = BTreeMap::new();
        let mut family_buckets: BTreeMap<String, Vec<&ScenarioReport>> = BTreeMap::new();
        for rep in reports {
            for (k, v) in &rep.transitions {
                *merged_transitions.entry(k.clone()).or_insert(0) += *v;
            }
            family_buckets
                .entry(rep.family.clone())
                .or_default()
                .push(rep);
        }

        let mut by_family = BTreeMap::new();
        for (family, items) in family_buckets {
            let total = items.len();
            let passed = items.iter().filter(|r| r.passed).count();
            let fam_amps: Vec<f64> = items.iter().map(|r| r.retry_amplification).collect();
            by_family.insert(
                family,
                FamilySummary {
                    total,
                    passed,
                    failed: total.saturating_sub(passed),
                    retry_amplification: RetryAmplificationStats::from_samples(&fam_amps),
                    duplicate_side_effects: items.iter().map(|r| r.duplicate_side_effects).sum(),
                    retry_after_violations: items.iter().map(|r| r.retry_after_violations).sum(),
                    total_tokens: items.iter().map(|r| r.tokens_used).sum(),
                    wasted_tokens: items.iter().map(|r| r.wasted_tokens).sum(),
                },
            );
        }

        Self {
            runtime,
            total_scenarios,
            passed_scenarios,
            failed_scenarios,
            pass_rate_pct,
            retry_amplification: RetryAmplificationStats::from_samples(&amps),
            total_tokens,
            wasted_tokens,
            wasted_token_ratio_pct,
            duplicate_side_effects,
            retry_after_violations,
            coverage: TransitionCoverage::from_counts(merged_transitions),
            by_family,
        }
    }
}

/// Top-level JSON report emitted by the seeded chaos suite runner and CLI.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SuiteReport {
    /// Report schema version (`"1.0"`).
    pub schema_version: String,
    /// Master suite PRNG seed.
    pub seed: u64,
    /// Number of seeded chaos scenarios executed per runtime.
    pub scenario_count: usize,
    /// Runtime execution mode.
    pub runtime_mode: SuiteRuntimeMode,
    /// Canonical SHA-256 of the timing-free report payload (identical across repeated runs).
    pub deterministic_sha256: String,
    /// Measured wall-clock elapsed milliseconds (omitted when `--omit-timing` is requested).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<u64>,
    /// Summary for `ResilientRuntime` (when executed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resilient: Option<RuntimeSuiteSummary>,
    /// Summary for `NaiveRuntime` (when executed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub naive: Option<RuntimeSuiteSummary>,
    /// Combined step-transition coverage across all executed runtimes.
    pub combined_coverage: TransitionCoverage,
    /// Optional per-scenario detailed reports.
    #[serde(skip_serializing_if = "Vec::is_empty", default)]
    pub scenarios: Vec<ScenarioReport>,
}

impl SuiteReport {
    /// Computes the canonical timing-free SHA-256 digest of this report.
    #[must_use]
    pub fn compute_deterministic_sha256(&self) -> String {
        let mut clone = self.clone();
        clone.elapsed_ms = None;
        clone.deterministic_sha256.clear();
        let val = serde_json::to_value(&clone).unwrap_or(serde_json::Value::Null);
        let canonical = canonical_json_string(&val);
        sha256_hex(canonical.as_bytes())
    }

    /// Strips wall-clock timing fields for byte-identical file comparison (`--omit-timing`).
    pub fn omit_timing(&mut self) {
        self.elapsed_ms = None;
    }
}

/// Telemetry report emitted by a live `stdio`/`sse` proxy session (`--report <path>`).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct SessionReport {
    /// Schedule name.
    pub schedule_name: String,
    /// PRNG seed used by the fault state machine.
    pub seed: u64,
    /// Recorded cassette `tools_schema_sha256`.
    pub tools_schema_sha256: String,
    /// Total `tools/call` steps executed.
    pub total_attempts: u32,
    /// Baseline healthy call count.
    pub baseline_healthy_calls: u32,
    /// Measured retry amplification.
    pub retry_amplification: f64,
    /// Total tokens accounted.
    pub tokens_used: u64,
    /// Wasted error/retry tokens.
    pub wasted_tokens: u64,
    /// Duplicate side effects observed.
    pub duplicate_side_effects: u32,
    /// `Retry-After` violations observed.
    pub retry_after_violations: u32,
    /// Number of late ghost responses suppressed after client-originated `notifications/cancelled`.
    #[serde(default)]
    pub suppressed_ghost_responses: u32,
    /// All invariant violations observed (`empty` == PASS).
    pub violations: Vec<ViolationKind>,
    /// True iff `violations.is_empty()`.
    pub passed: bool,
    /// Step-transition coverage recorded during the session.
    pub coverage: TransitionCoverage,
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

fn round3(v: f64) -> f64 {
    (v * 1000.0).round() / 1000.0
}

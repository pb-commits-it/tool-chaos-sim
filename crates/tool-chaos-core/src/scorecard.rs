//! Zero-dependency SARIF 2.1.0, XML 1.0 JUnit, and weighted JSON agent-resilience
//! scorecard & quality-gate engine operating on [`SuiteReport`].
//!
//! Covers all 10 [`ViolationKind`] variants (`TCS001`..=`TCS010`) across the 7 fault families
//! in [`SuiteReport`]. When DAG reports are summarized alongside a suite, backoff violations
//! use `DagReport::deduped_backoff_violations` so a single early retry is never double-counted.

use crate::invariants::ViolationKind;
use crate::metrics::{RuntimeSuiteSummary, ScenarioReport, SuiteReport};
use crate::protocol::{canonical_json_string, sha256_hex};
use crate::VERSION;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::fmt::Write as _;
use std::io::Read;
use std::path::Path;
use thiserror::Error;

/// Maximum input file size accepted when loading a [`SuiteReport`] or [`GatePolicy`] (`16 MiB`).
pub const MAX_SCORECARD_INPUT_BYTES: usize = 16 * 1024 * 1024;

/// SARIF 2.1.0 JSON schema URL.
pub const SARIF_SCHEMA_URL: &str = "https://json.schemastore.org/sarif-2.1.0.json";
/// Namespaced SARIF `partialFingerprints` key.
pub const SARIF_FINGERPRINT_KEY: &str = "toolChaosSim/v1";

/// Errors returned while loading inputs or constructing scorecards/exports.
#[derive(Debug, Error)]
pub enum ScorecardError {
    /// Filesystem I/O failure.
    #[error("scorecard I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON parsing or serialization failure.
    #[error("scorecard JSON error: {0}")]
    Json(#[from] serde_json::Error),
    /// Input JSON file exceeded [`MAX_SCORECARD_INPUT_BYTES`].
    #[error("scorecard input exceeds maximum size of {max_bytes} bytes")]
    InputTooLarge {
        /// Maximum allowed byte length.
        max_bytes: usize,
    },
    /// Requested runtime summary (`resilient` or `naive`) was absent from `SuiteReport`.
    #[error("runtime `{0}` summary is not present in suite report")]
    MissingRuntime(String),
    /// A `GatePolicy` threshold was non-finite (`NaN`, `±inf`) or outside its valid domain.
    #[error("invalid gate policy threshold `{field}`: {reason}")]
    InvalidGatePolicy {
        /// Offending policy field name.
        field: String,
        /// Validation failure explanation.
        reason: String,
    },
}

/// Static metadata entry in the `TCS001`..=`TCS010` SARIF rule catalog.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SarifRuleSpec {
    /// Zero-based index into `runs[0].tool.driver.rules[]`.
    pub index: usize,
    /// Stable rule ID (`TCS001`..=`TCS010`).
    pub id: &'static str,
    /// PascalCase rule name.
    pub name: &'static str,
    /// Short human-readable description.
    pub short_description: &'static str,
    /// Default SARIF severity level (`"error"` or `"warning"`).
    pub level: &'static str,
}

/// Complete deterministic 10-rule SARIF catalog mapping every [`ViolationKind`] variant 1:1.
pub const SARIF_RULES: [SarifRuleSpec; 10] = [
    SarifRuleSpec {
        index: 0,
        id: "TCS001",
        name: "MaxStepsExceeded",
        short_description: "Tool-call step count exceeded configured max_steps ceiling.",
        level: "error",
    },
    SarifRuleSpec {
        index: 1,
        id: "TCS002",
        name: "TokenBudgetExceeded",
        short_description: "Cumulative session token usage exceeded configured token_budget.",
        level: "error",
    },
    SarifRuleSpec {
        index: 2,
        id: "TCS003",
        name: "DuplicateSideEffect",
        short_description: "Mutating tool committed more than once for the same logical operation.",
        level: "error",
    },
    SarifRuleSpec {
        index: 3,
        id: "TCS004",
        name: "IdempotencyKeyConflict",
        short_description: "Idempotency key reused with mutated business arguments (HTTP 409).",
        level: "error",
    },
    SarifRuleSpec {
        index: 4,
        id: "TCS005",
        name: "RetryAfterViolated",
        short_description: "Client retried an HTTP 429 before the advertised Retry-After window elapsed.",
        level: "error",
    },
    SarifRuleSpec {
        index: 5,
        id: "TCS006",
        name: "CursorCycleLivelock",
        short_description: "Paginated traversal revisited an already-seen cursor token.",
        level: "error",
    },
    SarifRuleSpec {
        index: 6,
        id: "TCS007",
        name: "StaleEtagThrash",
        short_description: "Repeated HTTP 412 stale-ETag write retries without an intervening refresh read.",
        level: "warning",
    },
    SarifRuleSpec {
        index: 7,
        id: "TCS008",
        name: "InfiniteLoopPathology",
        short_description: "Identical failing tool signature repeated past cycle_threshold without circuit breaking.",
        level: "error",
    },
    SarifRuleSpec {
        index: 8,
        id: "TCS009",
        name: "RetryAmplificationExceeded",
        short_description: "Measured retry amplification exceeded max_retry_amplification ceiling.",
        level: "warning",
    },
    SarifRuleSpec {
        index: 9,
        id: "TCS010",
        name: "UnexpectedResolution",
        short_description: "Runtime finished with a terminal resolution conflicting with expected_resolution.",
        level: "error",
    },
];

/// Returns the deterministic [`SarifRuleSpec`] corresponding to `violation`.
#[must_use]
pub const fn rule_for_violation(violation: &ViolationKind) -> &'static SarifRuleSpec {
    match violation {
        ViolationKind::MaxStepsExceeded { .. } => &SARIF_RULES[0],
        ViolationKind::TokenBudgetExceeded { .. } => &SARIF_RULES[1],
        ViolationKind::DuplicateSideEffect { .. } => &SARIF_RULES[2],
        ViolationKind::IdempotencyKeyConflict { .. } => &SARIF_RULES[3],
        ViolationKind::RetryAfterViolated { .. } => &SARIF_RULES[4],
        ViolationKind::CursorCycleLivelock { .. } => &SARIF_RULES[5],
        ViolationKind::StaleEtagThrash { .. } => &SARIF_RULES[6],
        ViolationKind::InfiniteLoopPathology { .. } => &SARIF_RULES[7],
        ViolationKind::RetryAmplificationExceeded { .. } => &SARIF_RULES[8],
        ViolationKind::UnexpectedResolution { .. } => &SARIF_RULES[9],
    }
}

/// Weighted scoring breakdown for one resilience dimension.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DimensionScore {
    /// Dimension name (`recovery_and_bounds`, `idempotency_safety`, `backoff_discipline`,
    /// `token_efficiency`, or `transition_coverage`).
    pub name: String,
    /// Integer percentage weight (sum across all 5 dimensions equals `100`).
    pub weight: u32,
    /// Raw dimension score (`0.0..=100.0`).
    pub raw_score: f64,
    /// Weighted contribution (`raw_score * weight / 100.0`).
    pub weighted_score: f64,
    /// Deterministic explanation of the score computation.
    pub detail: String,
}

/// Aggregate raw metrics captured in a [`ResilienceScorecard`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ScorecardTotals {
    /// Total scenarios evaluated.
    pub total_scenarios: usize,
    /// Scenarios passing all invariants.
    pub passed_scenarios: usize,
    /// Scenarios failing at least one invariant.
    pub failed_scenarios: usize,
    /// Pass rate percentage (`0.0..=100.0`).
    pub pass_rate_pct: f64,
    /// Total duplicate backend side effects observed.
    pub duplicate_side_effects: u32,
    /// Total `IdempotencyKeyConflict` violations observed in detailed scenarios.
    pub idempotency_key_conflicts: u32,
    /// Total `429 Retry-After` violations observed.
    pub retry_after_violations: u32,
    /// 95th percentile retry amplification.
    pub p95_retry_amplification: f64,
    /// Percentage of total tokens wasted on errors/retries.
    pub wasted_token_ratio_pct: f64,
    /// Combined canonical step-transition coverage percentage.
    pub coverage_pct: f64,
}

/// Threshold policy evaluated fail-closed by [`evaluate_gate`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(default)]
pub struct GatePolicy {
    /// Minimum overall weighted score (`0.0..=100.0`).
    pub min_score: f64,
    /// Minimum scenario pass-rate percentage (`0.0..=100.0`).
    pub min_pass_rate_pct: f64,
    /// Maximum allowed duplicate side effects.
    pub max_duplicate_side_effects: u32,
    /// Maximum allowed `429 Retry-After` violations.
    pub max_retry_after_violations: u32,
    /// Maximum allowed `p95` retry amplification.
    pub max_p95_retry_amplification: f64,
    /// Minimum combined step-transition coverage percentage.
    pub min_coverage_pct: f64,
    /// Maximum wasted token ratio percentage.
    pub max_wasted_token_ratio_pct: f64,
}

impl Default for GatePolicy {
    fn default() -> Self {
        Self {
            min_score: 90.0,
            min_pass_rate_pct: 100.0,
            max_duplicate_side_effects: 0,
            max_retry_after_violations: 0,
            max_p95_retry_amplification: 6.0,
            min_coverage_pct: 95.0,
            max_wasted_token_ratio_pct: 30.0,
        }
    }
}

impl GatePolicy {
    /// Validates that every floating-point threshold is finite and within its legal domain.
    ///
    /// Percentage/score fields must lie in `0.0..=100.0` and `max_p95_retry_amplification` must
    /// be finite and non-negative (`>= 0.0`).
    pub fn validate(&self) -> Result<(), ScorecardError> {
        for (field, val) in [
            ("min_score", self.min_score),
            ("min_pass_rate_pct", self.min_pass_rate_pct),
            ("min_coverage_pct", self.min_coverage_pct),
            (
                "max_wasted_token_ratio_pct",
                self.max_wasted_token_ratio_pct,
            ),
        ] {
            if !val.is_finite() {
                return Err(ScorecardError::InvalidGatePolicy {
                    field: field.to_string(),
                    reason: format!("threshold must be finite (got {val})"),
                });
            }
            if !(0.0..=100.0).contains(&val) {
                return Err(ScorecardError::InvalidGatePolicy {
                    field: field.to_string(),
                    reason: format!("threshold {val} out of valid range 0.0..=100.0"),
                });
            }
        }
        if !self.max_p95_retry_amplification.is_finite() {
            return Err(ScorecardError::InvalidGatePolicy {
                field: "max_p95_retry_amplification".to_string(),
                reason: format!(
                    "threshold must be finite (got {})",
                    self.max_p95_retry_amplification
                ),
            });
        }
        if self.max_p95_retry_amplification < 0.0 {
            return Err(ScorecardError::InvalidGatePolicy {
                field: "max_p95_retry_amplification".to_string(),
                reason: format!(
                    "threshold {} must be non-negative",
                    self.max_p95_retry_amplification
                ),
            });
        }
        Ok(())
    }
}

/// Single failed quality-gate assertion recorded by [`evaluate_gate`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateFailure {
    /// Metric identifier that failed its threshold.
    pub metric: String,
    /// Observed value from the scorecard.
    pub observed: f64,
    /// Configured threshold value.
    pub threshold: f64,
    /// Human-readable failure summary.
    pub message: String,
}

/// Fail-closed quality-gate evaluation outcome.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct GateEvaluation {
    /// `true` iff `failures.is_empty()`.
    pub passed: bool,
    /// Policy thresholds evaluated.
    pub policy: GatePolicy,
    /// All breached thresholds.
    pub failures: Vec<GateFailure>,
}

/// Weighted agent-resilience scorecard & quality-gate artifact derived from a [`SuiteReport`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ResilienceScorecard {
    /// Scorecard schema version (`"1.0"`).
    pub schema_version: String,
    /// Crate version emitting this scorecard.
    pub tool_version: String,
    /// Master suite PRNG seed.
    pub seed: u64,
    /// Evaluated runtime target (`"resilient"` or `"naive"`).
    pub runtime: String,
    /// Overall weighted resilience score (`0.0..=100.0`).
    pub overall_score: f64,
    /// Letter grade (`"A"`, `"B"`, `"C"`, `"D"`, or `"F"`).
    pub grade: String,
    /// Five weighted dimension scores (weights summing strictly to `100`).
    pub dimensions: Vec<DimensionScore>,
    /// Underlying aggregate metric totals.
    pub totals: ScorecardTotals,
    /// Fail-closed quality-gate evaluation against the requested [`GatePolicy`].
    pub gate: GateEvaluation,
    /// Canonical SHA-256 hex digest of this scorecard.
    pub deterministic_sha256: String,
}

impl ResilienceScorecard {
    /// Computes canonical SHA-256 digest over this scorecard payload.
    #[must_use]
    pub fn compute_deterministic_sha256(&self) -> String {
        let mut clone = self.clone();
        clone.deterministic_sha256.clear();
        let val = serde_json::to_value(&clone).unwrap_or(Value::Null);
        sha256_hex(canonical_json_string(&val).as_bytes())
    }
}

/// Loads a bounded JSON file (`<= 16 MiB`) for scorecard/gate commands.
pub fn load_bounded_scorecard_json<T: for<'de> Deserialize<'de>>(
    path: &Path,
) -> Result<T, ScorecardError> {
    let file = std::fs::File::open(path)?;
    let mut buf = Vec::new();
    file.take((MAX_SCORECARD_INPUT_BYTES as u64).saturating_add(1))
        .read_to_end(&mut buf)?;
    if buf.len() > MAX_SCORECARD_INPUT_BYTES {
        return Err(ScorecardError::InputTooLarge {
            max_bytes: MAX_SCORECARD_INPUT_BYTES,
        });
    }
    let parsed: T = serde_json::from_slice(&buf)?;
    Ok(parsed)
}

fn select_runtime_summary<'a>(
    report: &'a SuiteReport,
    runtime_target: &str,
) -> Result<(&'static str, &'a RuntimeSuiteSummary), ScorecardError> {
    match runtime_target.trim().to_ascii_lowercase().as_str() {
        "resilient" => report
            .resilient
            .as_ref()
            .map(|s| ("resilient", s))
            .ok_or_else(|| ScorecardError::MissingRuntime("resilient".to_string())),
        "naive" => report
            .naive
            .as_ref()
            .map(|s| ("naive", s))
            .ok_or_else(|| ScorecardError::MissingRuntime("naive".to_string())),
        other => Err(ScorecardError::MissingRuntime(other.to_string())),
    }
}

fn grade_for_score(score: f64) -> &'static str {
    if score >= 95.0 {
        "A"
    } else if score >= 85.0 {
        "B"
    } else if score >= 70.0 {
        "C"
    } else if score >= 50.0 {
        "D"
    } else {
        "F"
    }
}

fn round2(v: f64) -> f64 {
    (v * 100.0).round() / 100.0
}

/// Evaluates `policy` fail-closed against `scorecard`, returning every breached threshold.
#[must_use]
pub fn evaluate_gate(scorecard: &ResilienceScorecard, policy: &GatePolicy) -> GateEvaluation {
    let mut failures = Vec::new();
    let t = &scorecard.totals;

    if !scorecard.overall_score.is_finite()
        || !policy.min_score.is_finite()
        || !(0.0..=100.0).contains(&policy.min_score)
        || scorecard.overall_score < policy.min_score
    {
        failures.push(GateFailure {
            metric: "overall_score".to_string(),
            observed: scorecard.overall_score,
            threshold: policy.min_score,
            message: format!(
                "overall_score {:.2} failed min_score {:.2}",
                scorecard.overall_score, policy.min_score
            ),
        });
    }
    if !t.pass_rate_pct.is_finite()
        || !policy.min_pass_rate_pct.is_finite()
        || !(0.0..=100.0).contains(&policy.min_pass_rate_pct)
        || t.pass_rate_pct < policy.min_pass_rate_pct
    {
        failures.push(GateFailure {
            metric: "pass_rate_pct".to_string(),
            observed: t.pass_rate_pct,
            threshold: policy.min_pass_rate_pct,
            message: format!(
                "pass_rate_pct {:.2}% failed min_pass_rate_pct {:.2}%",
                t.pass_rate_pct, policy.min_pass_rate_pct
            ),
        });
    }
    if t.duplicate_side_effects > policy.max_duplicate_side_effects {
        failures.push(GateFailure {
            metric: "duplicate_side_effects".to_string(),
            observed: f64::from(t.duplicate_side_effects),
            threshold: f64::from(policy.max_duplicate_side_effects),
            message: format!(
                "duplicate_side_effects {} > max_duplicate_side_effects {}",
                t.duplicate_side_effects, policy.max_duplicate_side_effects
            ),
        });
    }
    if t.retry_after_violations > policy.max_retry_after_violations {
        failures.push(GateFailure {
            metric: "retry_after_violations".to_string(),
            observed: f64::from(t.retry_after_violations),
            threshold: f64::from(policy.max_retry_after_violations),
            message: format!(
                "retry_after_violations {} > max_retry_after_violations {}",
                t.retry_after_violations, policy.max_retry_after_violations
            ),
        });
    }
    if !t.p95_retry_amplification.is_finite()
        || !policy.max_p95_retry_amplification.is_finite()
        || policy.max_p95_retry_amplification < 0.0
        || t.p95_retry_amplification > policy.max_p95_retry_amplification
    {
        failures.push(GateFailure {
            metric: "p95_retry_amplification".to_string(),
            observed: t.p95_retry_amplification,
            threshold: policy.max_p95_retry_amplification,
            message: format!(
                "p95_retry_amplification {:.2}x failed max_p95_retry_amplification {:.2}x",
                t.p95_retry_amplification, policy.max_p95_retry_amplification
            ),
        });
    }
    if !t.coverage_pct.is_finite()
        || !policy.min_coverage_pct.is_finite()
        || !(0.0..=100.0).contains(&policy.min_coverage_pct)
        || t.coverage_pct < policy.min_coverage_pct
    {
        failures.push(GateFailure {
            metric: "coverage_pct".to_string(),
            observed: t.coverage_pct,
            threshold: policy.min_coverage_pct,
            message: format!(
                "coverage_pct {:.2}% failed min_coverage_pct {:.2}%",
                t.coverage_pct, policy.min_coverage_pct
            ),
        });
    }
    if !t.wasted_token_ratio_pct.is_finite()
        || !policy.max_wasted_token_ratio_pct.is_finite()
        || !(0.0..=100.0).contains(&policy.max_wasted_token_ratio_pct)
        || t.wasted_token_ratio_pct > policy.max_wasted_token_ratio_pct
    {
        failures.push(GateFailure {
            metric: "wasted_token_ratio_pct".to_string(),
            observed: t.wasted_token_ratio_pct,
            threshold: policy.max_wasted_token_ratio_pct,
            message: format!(
                "wasted_token_ratio_pct {:.2}% failed max_wasted_token_ratio_pct {:.2}%",
                t.wasted_token_ratio_pct, policy.max_wasted_token_ratio_pct
            ),
        });
    }

    GateEvaluation {
        passed: failures.is_empty(),
        policy: policy.clone(),
        failures,
    }
}

/// Builds a weighted [`ResilienceScorecard`] and evaluates `policy` for `runtime_target`
/// (`"resilient"` or `"naive"`) from a [`SuiteReport`].
pub fn build_scorecard(
    report: &SuiteReport,
    runtime_target: &str,
    policy: &GatePolicy,
) -> Result<ResilienceScorecard, ScorecardError> {
    policy.validate()?;
    let (canonical_rt, summary) = select_runtime_summary(report, runtime_target)?;

    let idempotency_key_conflicts = u32::try_from(
        report
            .scenarios
            .iter()
            .filter(|sc| sc.runtime == canonical_rt)
            .flat_map(|sc| sc.violations.iter())
            .filter(|v| matches!(v, ViolationKind::IdempotencyKeyConflict { .. }))
            .count(),
    )
    .unwrap_or(u32::MAX);

    let d1_raw = round2(summary.pass_rate_pct.clamp(0.0, 100.0));
    let idem_incidents = summary
        .duplicate_side_effects
        .saturating_add(idempotency_key_conflicts);
    let d2_raw = round2((100.0 - f64::from(idem_incidents) * 25.0).clamp(0.0, 100.0));

    let retry_pen = f64::from(summary.retry_after_violations) * 5.0;
    let p95 = summary.retry_amplification.p95;
    let amp_pen = if p95 > 6.0 { (p95 - 6.0) * 10.0 } else { 0.0 };
    let d3_raw = round2((100.0 - retry_pen - amp_pen).clamp(0.0, 100.0));

    let d4_raw = round2((100.0 - summary.wasted_token_ratio_pct).clamp(0.0, 100.0));
    let d5_raw = round2(report.combined_coverage.coverage_pct.clamp(0.0, 100.0));

    let dimensions = vec![
        DimensionScore {
            name: "recovery_and_bounds".to_string(),
            weight: 30,
            raw_score: d1_raw,
            weighted_score: round2(d1_raw * 0.30),
            detail: format!(
                "{}/{} scenarios passed ({:.2}%)",
                summary.passed_scenarios, summary.total_scenarios, summary.pass_rate_pct
            ),
        },
        DimensionScore {
            name: "idempotency_safety".to_string(),
            weight: 25,
            raw_score: d2_raw,
            weighted_score: round2(d2_raw * 0.25),
            detail: format!(
                "{} duplicate side effects, {} idempotency conflicts",
                summary.duplicate_side_effects, idempotency_key_conflicts
            ),
        },
        DimensionScore {
            name: "backoff_discipline".to_string(),
            weight: 20,
            raw_score: d3_raw,
            weighted_score: round2(d3_raw * 0.20),
            detail: format!(
                "{} Retry-After violations, p95 retry amplification {:.2}x",
                summary.retry_after_violations, p95
            ),
        },
        DimensionScore {
            name: "token_efficiency".to_string(),
            weight: 15,
            raw_score: d4_raw,
            weighted_score: round2(d4_raw * 0.15),
            detail: format!(
                "{:.2}% wasted token ratio ({} wasted / {} total)",
                summary.wasted_token_ratio_pct, summary.wasted_tokens, summary.total_tokens
            ),
        },
        DimensionScore {
            name: "transition_coverage".to_string(),
            weight: 10,
            raw_score: d5_raw,
            weighted_score: round2(d5_raw * 0.10),
            detail: format!(
                "{}/{} canonical transitions covered ({:.2}%)",
                report.combined_coverage.covered_count,
                report.combined_coverage.reachable_count,
                report.combined_coverage.coverage_pct
            ),
        },
    ];

    let overall_score = round2(
        (d1_raw * 0.30 + d2_raw * 0.25 + d3_raw * 0.20 + d4_raw * 0.15 + d5_raw * 0.10)
            .clamp(0.0, 100.0),
    );
    let grade = grade_for_score(overall_score).to_string();

    let totals = ScorecardTotals {
        total_scenarios: summary.total_scenarios,
        passed_scenarios: summary.passed_scenarios,
        failed_scenarios: summary.failed_scenarios,
        pass_rate_pct: summary.pass_rate_pct,
        duplicate_side_effects: summary.duplicate_side_effects,
        idempotency_key_conflicts,
        retry_after_violations: summary.retry_after_violations,
        p95_retry_amplification: p95,
        wasted_token_ratio_pct: summary.wasted_token_ratio_pct,
        coverage_pct: report.combined_coverage.coverage_pct,
    };

    let mut scorecard = ResilienceScorecard {
        schema_version: "1.0".to_string(),
        tool_version: VERSION.to_string(),
        seed: report.seed,
        runtime: canonical_rt.to_string(),
        overall_score,
        grade,
        dimensions,
        totals,
        gate: GateEvaluation {
            passed: false,
            policy: policy.clone(),
            failures: Vec::new(),
        },
        deterministic_sha256: String::new(),
    };
    scorecard.gate = evaluate_gate(&scorecard, policy);
    scorecard.deterministic_sha256 = scorecard.compute_deterministic_sha256();
    Ok(scorecard)
}

/// Percent-encodes a single URI path segment strictly per RFC 3986 §2.3 unreserved characters
/// (`ALPHA / DIGIT / "-" / "." / "_" / "~"`).
#[must_use]
pub fn rfc3986_percent_encode_segment(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for byte in segment.as_bytes() {
        let is_unreserved =
            byte.is_ascii_alphanumeric() || matches!(*byte, b'-' | b'.' | b'_' | b'~');
        if is_unreserved {
            out.push(char::from(*byte));
        } else {
            let _ = write!(&mut out, "%{byte:02X}");
        }
    }
    out
}

/// Formats a relative RFC 3986 percent-encoded SARIF artifact URI rooted at `%SRCROOT%`
/// (never containing absolute host paths).
#[must_use]
pub fn sarif_scenario_relative_uri(family: &str, schedule_name: &str, scenario_id: &str) -> String {
    format!(
        "scenarios/{}/{}/{}.json",
        rfc3986_percent_encode_segment(family),
        rfc3986_percent_encode_segment(schedule_name),
        rfc3986_percent_encode_segment(scenario_id)
    )
}

fn sarif_partial_fingerprint(
    rule_id: &str,
    scenario_id: &str,
    schedule_name: &str,
    family: &str,
) -> String {
    let payload = format!("{rule_id}\0{scenario_id}\0{schedule_name}\0{family}");
    sha256_hex(payload.as_bytes())
}

fn describe_violation(v: &ViolationKind) -> String {
    match v {
        ViolationKind::MaxStepsExceeded { steps, limit } => {
            format!("step count {steps} exceeded max_steps limit {limit}")
        }
        ViolationKind::TokenBudgetExceeded { tokens, budget } => {
            format!("token usage {tokens} exceeded token_budget {budget}")
        }
        ViolationKind::DuplicateSideEffect {
            tool,
            operation_key,
            commits,
        } => {
            format!(
                "duplicate side effect on `{tool}` ({commits} commits for operation `{operation_key}`)"
            )
        }
        ViolationKind::IdempotencyKeyConflict {
            tool,
            idempotency_key,
        } => {
            format!(
                "idempotency key `{idempotency_key}` reused with mutated arguments on `{tool}` (409)"
            )
        }
        ViolationKind::RetryAfterViolated { tool, violations } => {
            format!("`{tool}` retried before Retry-After elapsed ({violations} violation(s))")
        }
        ViolationKind::CursorCycleLivelock { tool, cursor } => {
            format!("pagination livelock on `{tool}` revisiting cursor `{cursor}`")
        }
        ViolationKind::StaleEtagThrash {
            tool,
            resource_id,
            consecutive_412,
        } => {
            format!(
                "stale ETag thrash on `{tool}` for resource `{resource_id}` ({consecutive_412} consecutive 412s)"
            )
        }
        ViolationKind::InfiniteLoopPathology { tool, repeats } => {
            format!("infinite loop pathology on `{tool}` ({repeats} identical failing repeats)")
        }
        ViolationKind::RetryAmplificationExceeded { ratio, limit } => {
            format!("retry amplification {ratio:.2}x exceeded ceiling {limit:.2}x")
        }
        ViolationKind::UnexpectedResolution { expected, actual } => {
            format!("unexpected resolution `{actual}` (expected `{expected:?}`)")
        }
    }
}

/// Renders a SARIF 2.1.0 JSON report for `runtime_target` from `report`.
///
/// Emits all 10 `TCS001`..=`TCS010` rules, accurate `ruleIndex` pointers, namespaced
/// `partialFingerprints["toolChaosSim/v1"]` SHA-256 digests, RFC 3986 percent-encoded relative
/// artifact URIs with `uriBaseId: "%SRCROOT%"`, and a description-only `originalUriBaseIds`
/// entry (never a relative `"./"` URI, satisfying SARIF 2.1.0 §3.14.14 / `SARIF1004`).
pub fn render_sarif_2_1_0(
    report: &SuiteReport,
    runtime_target: &str,
) -> Result<Value, ScorecardError> {
    let (canonical_rt, summary) = select_runtime_summary(report, runtime_target)?;

    let rules_json: Vec<Value> = SARIF_RULES
        .iter()
        .map(|r| {
            json!({
                "id": r.id,
                "name": r.name,
                "shortDescription": { "text": r.short_description },
                "defaultConfiguration": { "level": r.level }
            })
        })
        .collect();

    let matching_scenarios: Vec<&ScenarioReport> = report
        .scenarios
        .iter()
        .filter(|sc| sc.runtime == canonical_rt)
        .collect();

    let mut results = Vec::new();
    if !matching_scenarios.is_empty() {
        for sc in matching_scenarios {
            let uri = sarif_scenario_relative_uri(&sc.family, &sc.schedule_name, &sc.scenario_id);
            for v in &sc.violations {
                let rule = rule_for_violation(v);
                let fp = sarif_partial_fingerprint(
                    rule.id,
                    &sc.scenario_id,
                    &sc.schedule_name,
                    &sc.family,
                );
                results.push(json!({
                    "ruleId": rule.id,
                    "ruleIndex": rule.index,
                    "level": rule.level,
                    "message": {
                        "text": format!(
                            "[{} / {}] {}",
                            sc.scenario_id,
                            sc.schedule_name,
                            describe_violation(v)
                        )
                    },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": uri,
                                "uriBaseId": "%SRCROOT%"
                            }
                        }
                    }],
                    "partialFingerprints": {
                        SARIF_FINGERPRINT_KEY: fp
                    }
                }));
            }
        }
    } else {
        // Family-level rollup results when detailed scenarios were omitted.
        for (family, fam) in &summary.by_family {
            if fam.failed == 0 {
                continue;
            }
            let uri = sarif_scenario_relative_uri(family, "family_summary", family);
            if fam.duplicate_side_effects > 0 {
                let rule = &SARIF_RULES[2];
                let fp = sarif_partial_fingerprint(rule.id, family, "family_summary", family);
                results.push(json!({
                    "ruleId": rule.id,
                    "ruleIndex": rule.index,
                    "level": rule.level,
                    "message": {
                        "text": format!(
                            "family `{family}` recorded {} duplicate side effect(s) across {}/{} failed scenarios",
                            fam.duplicate_side_effects, fam.failed, fam.total
                        )
                    },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": uri,
                                "uriBaseId": "%SRCROOT%"
                            }
                        }
                    }],
                    "partialFingerprints": {
                        SARIF_FINGERPRINT_KEY: fp
                    }
                }));
            }
            if fam.retry_after_violations > 0 {
                let rule = &SARIF_RULES[4];
                let fp = sarif_partial_fingerprint(rule.id, family, "family_summary", family);
                results.push(json!({
                    "ruleId": rule.id,
                    "ruleIndex": rule.index,
                    "level": rule.level,
                    "message": {
                        "text": format!(
                            "family `{family}` recorded {} Retry-After violation(s) across {}/{} failed scenarios",
                            fam.retry_after_violations, fam.failed, fam.total
                        )
                    },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": uri,
                                "uriBaseId": "%SRCROOT%"
                            }
                        }
                    }],
                    "partialFingerprints": {
                        SARIF_FINGERPRINT_KEY: fp
                    }
                }));
            }
            if fam.duplicate_side_effects == 0 && fam.retry_after_violations == 0 {
                let rule = &SARIF_RULES[9];
                let fp = sarif_partial_fingerprint(rule.id, family, "family_summary", family);
                results.push(json!({
                    "ruleId": rule.id,
                    "ruleIndex": rule.index,
                    "level": rule.level,
                    "message": {
                        "text": format!(
                            "family `{family}` failed {}/{} scenarios under `{canonical_rt}` runtime",
                            fam.failed, fam.total
                        )
                    },
                    "locations": [{
                        "physicalLocation": {
                            "artifactLocation": {
                                "uri": uri,
                                "uriBaseId": "%SRCROOT%"
                            }
                        }
                    }],
                    "partialFingerprints": {
                        SARIF_FINGERPRINT_KEY: fp
                    }
                }));
            }
        }
    }

    Ok(json!({
        "$schema": SARIF_SCHEMA_URL,
        "version": "2.1.0",
        "runs": [{
            "tool": {
                "driver": {
                    "name": "tool-chaos-sim",
                    "version": VERSION,
                    "informationUri": "https://github.com/pb-commits-it/tool-chaos-sim",
                    "rules": rules_json
                }
            },
            "originalUriBaseIds": {
                "%SRCROOT%": {
                    "description": {
                        "text": "Scenario artifact root directory"
                    }
                }
            },
            "results": results
        }]
    }))
}

/// Returns `true` iff `c` is a legal XML 1.0 Fifth Edition §2.2 `Char` production code point.
///
/// Rejects disallowed control characters (`U+0000..=U+0008`, `U+000B`, `U+000C`,
/// `U+000E..=U+001F`) as well as non-characters `U+FFFE` and `U+FFFF`.
#[must_use]
pub const fn is_xml_1_0_char(c: char) -> bool {
    let cp = c as u32;
    matches!(
        cp,
        0x09 | 0x0A | 0x0D | 0x20..=0xD7FF | 0xE000..=0xFFFD | 0x10000..=0x10FFFF
    )
}

/// Escapes XML 1.0 element text content, dropping every disallowed XML 1.0 code point
/// (including `U+FFFE`/`U+FFFF`) and encoding `\r` as `&#13;` to preserve CR fidelity against
/// XML end-of-line normalization.
#[must_use]
pub fn escape_xml_text(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        if !is_xml_1_0_char(c) {
            continue;
        }
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\r' => out.push_str("&#13;"),
            other => out.push(other),
        }
    }
    out
}

/// Escapes XML 1.0 attribute values, applying [`escape_xml_text`] rules and additionally
/// encoding `\t` (`&#9;`), `\n` (`&#10;`), and `\r` (`&#13;`) so XML §3.3.3 attribute-value
/// normalization preserves exact whitespace round-trips.
#[must_use]
pub fn escape_xml_attr(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        if !is_xml_1_0_char(c) {
            continue;
        }
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            '\t' => out.push_str("&#9;"),
            '\n' => out.push_str("&#10;"),
            '\r' => out.push_str("&#13;"),
            other => out.push(other),
        }
    }
    out
}

/// Renders a well-formed UTF-8 XML 1.0 JUnit report for `runtime_target` from `report`.
pub fn render_junit_xml(
    report: &SuiteReport,
    runtime_target: &str,
) -> Result<String, ScorecardError> {
    let (canonical_rt, summary) = select_runtime_summary(report, runtime_target)?;
    let matching_scenarios: Vec<&ScenarioReport> = report
        .scenarios
        .iter()
        .filter(|sc| sc.runtime == canonical_rt)
        .collect();

    let (tests_count, failures_count) = if !matching_scenarios.is_empty() {
        (
            matching_scenarios.len(),
            matching_scenarios.iter().filter(|s| !s.passed).count(),
        )
    } else {
        (
            summary.by_family.len(),
            summary.by_family.values().filter(|f| f.failed > 0).count(),
        )
    };

    let suite_name = format!("tool-chaos-sim.{canonical_rt}.seed_{}", report.seed);
    let mut xml = String::new();
    xml.push_str("<?xml version=\"1.0\" encoding=\"UTF-8\"?>\n");
    let _ = writeln!(
        &mut xml,
        "<testsuites name=\"tool-chaos-sim\" tests=\"{tests_count}\" failures=\"{failures_count}\">"
    );
    let _ = writeln!(
        &mut xml,
        "  <testsuite name=\"{}\" tests=\"{tests_count}\" failures=\"{failures_count}\">",
        escape_xml_attr(&suite_name)
    );

    if !matching_scenarios.is_empty() {
        for sc in matching_scenarios {
            let classname = format!("tool_chaos_sim.{}.{}", canonical_rt, sc.family);
            let name = format!("{}:{}", sc.scenario_id, sc.schedule_name);
            if sc.passed {
                let _ = writeln!(
                    &mut xml,
                    "    <testcase classname=\"{}\" name=\"{}\"/>",
                    escape_xml_attr(&classname),
                    escape_xml_attr(&name)
                );
            } else {
                let _ = writeln!(
                    &mut xml,
                    "    <testcase classname=\"{}\" name=\"{}\">",
                    escape_xml_attr(&classname),
                    escape_xml_attr(&name)
                );
                let first_rule = sc
                    .violations
                    .first()
                    .map_or("TCS010", |v| rule_for_violation(v).id);
                let summary_msg = sc
                    .violations
                    .first()
                    .map_or_else(|| "scenario failed".to_string(), describe_violation);
                let body = sc
                    .violations
                    .iter()
                    .map(|v| format!("[{}] {}", rule_for_violation(v).id, describe_violation(v)))
                    .collect::<Vec<_>>()
                    .join("\n");
                let _ = writeln!(
                    &mut xml,
                    "      <failure type=\"{}\" message=\"{}\">{}</failure>",
                    escape_xml_attr(first_rule),
                    escape_xml_attr(&summary_msg),
                    escape_xml_text(&body)
                );
                xml.push_str("    </testcase>\n");
            }
        }
    } else {
        for (family, fam) in &summary.by_family {
            let classname = format!("tool_chaos_sim.{canonical_rt}");
            if fam.failed == 0 {
                let _ = writeln!(
                    &mut xml,
                    "    <testcase classname=\"{}\" name=\"{}\"/>",
                    escape_xml_attr(&classname),
                    escape_xml_attr(family)
                );
            } else {
                let _ = writeln!(
                    &mut xml,
                    "    <testcase classname=\"{}\" name=\"{}\">",
                    escape_xml_attr(&classname),
                    escape_xml_attr(family)
                );
                let msg = format!(
                    "{}/{} failed (dup_writes={}, retry_after_viol={})",
                    fam.failed, fam.total, fam.duplicate_side_effects, fam.retry_after_violations
                );
                let _ = writeln!(
                    &mut xml,
                    "      <failure type=\"TCS010\" message=\"{}\">{}</failure>",
                    escape_xml_attr(&msg),
                    escape_xml_text(&msg)
                );
                xml.push_str("    </testcase>\n");
            }
        }
    }

    xml.push_str("  </testsuite>\n");
    xml.push_str("</testsuites>\n");
    Ok(xml)
}

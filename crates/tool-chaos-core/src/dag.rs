//! Multi-tool dependency DAG and concurrent fan-out fault state machines with causal barriers.
//!
//! Models multi-branch agent workflows with deterministic `SeededRng` interleaving,
//! node-ID causal barriers (`AllSucceeded`, `Quorum`, `FailFastCancel`), shared rate-limit
//! buckets, cross-tool causal fault cascades, and shared-resource OCC contention.

use crate::cassette::{is_idempotency_key_name, Cassette};
use crate::fault::{
    extract_resource_id, ExpectedResolution, FaultAction, FaultMachine, FaultRule, FaultSchedule,
    FaultState, FaultType,
};
use crate::invariants::{InvariantConfig, ViolationKind};
use crate::metrics::{SuiteRuntimeMode, TransitionCoverage};
use crate::protocol::{canonical_json_string, sha256_hex, JsonRpcId};
use crate::rng::SeededRng;
use crate::session::{ChaosSession, SessionDispatch};
use crate::suite::demo_ops_cassette;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io::Read;
use std::path::Path;
use std::time::Instant;
use thiserror::Error;

/// Maximum number of nodes permitted in a single [`DagSpec`].
pub const MAX_DAG_NODES: usize = 256;
/// Maximum number of directed edges (`depends_on` plus expanded barrier edges) in a [`DagSpec`].
pub const MAX_DAG_EDGES: usize = 4_096;
/// Maximum number of causal barriers permitted in a single [`DagSpec`].
pub const MAX_DAG_BARRIERS: usize = 64;
/// Maximum per-node retry limit permitted in a [`DagNode`].
pub const MAX_DAG_NODE_RETRIES: u32 = 16;
/// Maximum serialized byte size allowed when loading a [`DagSpec`] from disk (`4 MiB`).
pub const MAX_DAG_SPEC_BYTES: usize = 4 * 1024 * 1024;
/// Hard upper bound on steps executed inside one [`DagSession`].
pub const MAX_DAG_SESSION_STEPS: u32 = 512;
/// Maximum scenario count accepted by [`run_dag_suite_checked`] and the CLI `dag` command.
pub const MAX_DAG_CLI_SCENARIOS: usize = 10_000;

fn default_node_max_retries() -> u32 {
    3
}

/// Compensating action invoked to roll back a committed mutating sibling on `FailFastCancel`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompensationSpec {
    /// Tool name to invoke for compensation.
    pub tool: String,
    /// Arguments passed to the compensating tool.
    #[serde(default)]
    pub args: Value,
}

/// Single tool-invocation node inside a [`DagSpec`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DagNode {
    /// Unique node identifier within the DAG.
    pub id: String,
    /// MCP tool name executed by this node.
    pub tool: String,
    /// Base JSON arguments supplied to the tool.
    #[serde(default)]
    pub args: Value,
    /// Predecessor node IDs that must succeed before this node becomes ready.
    #[serde(default)]
    pub depends_on: Vec<String>,
    /// Optional stable idempotency key attached to mutating invocations.
    #[serde(default)]
    pub idempotency_key: Option<String>,
    /// Optional compensating action required if a `FailFastCancel` sibling fails after commit.
    #[serde(default)]
    pub compensating_tool: Option<CompensationSpec>,
    /// Maximum retry attempts allowed after the initial call (`<= MAX_DAG_NODE_RETRIES`).
    #[serde(default = "default_node_max_retries")]
    pub max_retries: u32,
}

/// Release and failure policy governing a [`CausalBarrier`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum BarrierMode {
    /// Releases gated nodes only once every node in `wait_for` has succeeded.
    AllSucceeded,
    /// Releases gated nodes once at least `required` nodes in `wait_for` have succeeded,
    /// resolving immediately as failed once `terminal_failed > wait_for.len() - required`.
    ///
    /// Note: any `Quorum` barrier that gates one of its own `wait_for` nodes introduces a
    /// self-cycle in the combined dependency graph and is conservatively rejected during
    /// validation as [`DagError::BarrierDeadlock`].
    Quorum {
        /// Minimum number of succeeded `wait_for` nodes (`1..=wait_for.len()`).
        required: usize,
    },
    /// Releases gated nodes when all `wait_for` nodes succeed; if any `wait_for` node enters
    /// terminal failure, immediately cancels all pending and in-flight/retrying siblings and
    /// requires compensation for every sibling that already committed a mutating side effect.
    FailFastCancel,
}

/// Causal synchronization barrier gating downstream nodes on a set of predecessor node IDs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CausalBarrier {
    /// Unique barrier identifier within the DAG.
    pub id: String,
    /// Predecessor node IDs monitored by this barrier.
    #[serde(default)]
    pub wait_for: Vec<String>,
    /// Explicit downstream node IDs gated by this barrier.
    #[serde(default)]
    pub release_nodes: Vec<String>,
    /// Tool names expanded during validation to all nodes invoking those tools.
    #[serde(default)]
    pub release_tools: Vec<String>,
    /// Synchronization mode for this barrier.
    pub mode: BarrierMode,
}

/// Cross-tool fault rule spanning multiple tools or concurrent fan-out branches.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CrossToolFaultRule {
    /// Shared rate-limit quota enforcing a single `Retry-After` clock across sibling tools.
    SharedRateLimitBucket {
        /// Bucket identifier.
        bucket_id: String,
        /// Tool names sharing this rate-limit bucket.
        tools: Vec<String>,
        /// Number of compliant rate-limited hits before the bucket recovers.
        burst_count: u32,
        /// Required backoff window in milliseconds across all tools in `tools`.
        retry_after_ms: u64,
    },
    /// Deterministic fault cascade arming `injected` on `target_tool` once `trigger_tool`
    /// observes `on_fault`.
    CausalCascade {
        /// Upstream tool whose observed fault triggers the cascade.
        trigger_tool: String,
        /// Fault state on `trigger_tool` that arms the cascade.
        on_fault: FaultState,
        /// Downstream tool that receives the cascaded fault.
        target_tool: String,
        /// Fault state machine injected onto `target_tool` once armed.
        injected: FaultType,
    },
    /// Shared optimistic-concurrency resource contended by concurrent writer tools.
    SharedResourceContention {
        /// Target resource identifier (e.g., an `order_id`).
        resource_id: String,
        /// Writer tool names contending on `resource_id`.
        writers: Vec<String>,
        /// Initial resource version (`1` -> `"v1"`).
        initial_version: u32,
    },
}

/// Declarative multi-tool workflow DAG specification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DagSpec {
    /// Human-readable DAG scenario name.
    #[serde(default)]
    pub name: String,
    /// Nodes comprising the workflow graph.
    #[serde(default)]
    pub nodes: Vec<DagNode>,
    /// Causal barriers coordinating fan-in / quorum / fail-fast cancellation.
    #[serde(default)]
    pub barriers: Vec<CausalBarrier>,
    /// Cross-tool fault rules evaluated across fan-out branches.
    #[serde(default)]
    pub cross_tool_faults: Vec<CrossToolFaultRule>,
    /// Expected terminal resolution for resilient DAG runtimes.
    #[serde(default)]
    pub expected_resolution: ExpectedResolution,
}

/// Errors produced when loading, validating, or executing a [`DagSpec`].
#[derive(Debug, Error)]
pub enum DagError {
    /// Filesystem I/O failure.
    #[error("DAG I/O error: {0}")]
    Io(#[from] std::io::Error),
    /// JSON parsing or serialization failure.
    #[error("DAG JSON error: {0}")]
    Json(#[from] serde_json::Error),
    /// Input DAG specification exceeded [`MAX_DAG_SPEC_BYTES`].
    #[error("DAG specification exceeds maximum size of {max_bytes} bytes")]
    SpecTooLarge {
        /// Maximum allowed byte length.
        max_bytes: usize,
    },
    /// DAG contains zero nodes.
    #[error("DAG specification must contain at least one node")]
    EmptyGraph,
    /// Node count exceeded [`MAX_DAG_NODES`].
    #[error("DAG node count {count} exceeds maximum {max}")]
    TooManyNodes {
        /// Observed node count.
        count: usize,
        /// Configured ceiling.
        max: usize,
    },
    /// Combined edge count exceeded [`MAX_DAG_EDGES`].
    #[error("DAG combined edge count {count} exceeds maximum {max}")]
    TooManyEdges {
        /// Observed or pre-computed edge count.
        count: usize,
        /// Configured ceiling.
        max: usize,
    },
    /// Barrier count exceeded [`MAX_DAG_BARRIERS`].
    #[error("DAG barrier count {count} exceeds maximum {max}")]
    TooManyBarriers {
        /// Observed barrier count.
        count: usize,
        /// Configured ceiling.
        max: usize,
    },
    /// A node requested more retries than [`MAX_DAG_NODE_RETRIES`].
    #[error("node `{node_id}` max_retries {max_retries} exceeds maximum {max}")]
    RetryLimitExceeded {
        /// Offending node ID.
        node_id: String,
        /// Requested retry count.
        max_retries: u32,
        /// Configured ceiling.
        max: u32,
    },
    /// Node ID was empty.
    #[error("DAG node id cannot be empty")]
    EmptyNodeId,
    /// Barrier ID was empty.
    #[error("DAG barrier id cannot be empty")]
    EmptyBarrierId,
    /// Duplicate node ID detected.
    #[error("duplicate DAG node id `{0}`")]
    DuplicateNodeId(String),
    /// Duplicate barrier ID detected.
    #[error("duplicate DAG barrier id `{0}`")]
    DuplicateBarrierId(String),
    /// Node `depends_on` referenced an unknown node ID.
    #[error("node `{node_id}` depends on unknown node `{dependency}`")]
    UnknownDependency {
        /// Referencing node ID.
        node_id: String,
        /// Missing dependency ID.
        dependency: String,
    },
    /// Barrier `wait_for` or `release_nodes` referenced an unknown node ID.
    #[error("barrier `{barrier_id}` references unknown node `{node_id}`")]
    UnknownBarrierNode {
        /// Referencing barrier ID.
        barrier_id: String,
        /// Missing node ID.
        node_id: String,
    },
    /// Barrier `release_tools` referenced a tool name not used by any DAG node.
    #[error("barrier `{barrier_id}` release_tools references unknown tool `{tool}`")]
    UnknownBarrierTool {
        /// Referencing barrier ID.
        barrier_id: String,
        /// Unmatched tool name.
        tool: String,
    },
    /// Barrier `wait_for` set was empty.
    #[error("barrier `{barrier_id}` must specify at least one wait_for node")]
    EmptyBarrierWaitSet {
        /// Offending barrier ID.
        barrier_id: String,
    },
    /// Barrier resolved to zero gated nodes.
    #[error(
        "barrier `{barrier_id}` must gate at least one node via release_nodes or release_tools"
    )]
    EmptyBarrierReleaseSet {
        /// Offending barrier ID.
        barrier_id: String,
    },
    /// Quorum `required` count was `0` or exceeded `wait_for.len()`.
    #[error("barrier `{barrier_id}` has invalid quorum required={required} for wait_for_len={wait_for_len}")]
    InvalidQuorum {
        /// Offending barrier ID.
        barrier_id: String,
        /// Requested quorum count.
        required: usize,
        /// Number of unique `wait_for` nodes.
        wait_for_len: usize,
    },
    /// Cycle detected among `depends_on` edges.
    #[error("cycle detected in DAG depends_on graph involving nodes: {nodes:?}")]
    CycleDetected {
        /// Sorted node IDs participating in or blocked by the cycle.
        nodes: Vec<String>,
    },
    /// Deadlock cycle detected in the combined `depends_on` + barrier graph.
    #[error("causal barrier deadlock involving barrier `{barrier_id}` and nodes: {nodes:?}")]
    BarrierDeadlock {
        /// Barrier contributing to the deadlock.
        barrier_id: String,
        /// Sorted node IDs participating in or blocked by the deadlock.
        nodes: Vec<String>,
    },
    /// Caller attempted to execute an unknown node ID.
    #[error("unknown DAG node `{0}`")]
    UnknownNode(String),
    /// Scenario count outside `1..=MAX_DAG_CLI_SCENARIOS`.
    #[error("DAG scenario count {count} out of bounds (expected 1..={max})")]
    InvalidScenarioCount {
        /// Requested scenario count.
        count: usize,
        /// Configured ceiling.
        max: usize,
    },
}

/// Barrier with `release_nodes` and `release_tools` fully expanded to validated node IDs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResolvedBarrier {
    /// Barrier identifier.
    pub id: String,
    /// Deduplicated predecessor node IDs.
    pub wait_for: BTreeSet<String>,
    /// Deduplicated gated downstream node IDs.
    pub gated_nodes: BTreeSet<String>,
    /// Synchronization mode.
    pub mode: BarrierMode,
}

/// Validated, acyclic [`DagSpec`] with expanded barriers and deterministic topological ordering.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ValidatedDag {
    /// Original validated DAG specification.
    pub spec: DagSpec,
    /// Deterministic topological order over the combined `depends_on` + barrier graph.
    pub topo_order: Vec<String>,
    /// Barriers with expanded node-ID gating sets.
    pub resolved_barriers: Vec<ResolvedBarrier>,
    /// Total directed edge count (`depends_on` + expanded barrier edges).
    pub edge_count: usize,
}

impl DagSpec {
    /// Loads a [`DagSpec`] from disk using a bounded `4 MiB` read cap.
    pub fn load_from_path(path: &Path) -> Result<Self, DagError> {
        let file = std::fs::File::open(path)?;
        let mut buf = Vec::new();
        file.take((MAX_DAG_SPEC_BYTES as u64).saturating_add(1))
            .read_to_end(&mut buf)?;
        if buf.len() > MAX_DAG_SPEC_BYTES {
            return Err(DagError::SpecTooLarge {
                max_bytes: MAX_DAG_SPEC_BYTES,
            });
        }
        let spec: Self = serde_json::from_slice(&buf)?;
        Ok(spec)
    }

    /// Validates resource caps, references, quorum bounds, `depends_on` acyclicity, and
    /// combined `depends_on` + barrier deadlock freedom.
    ///
    /// Edge counts across all expanded barriers are computed arithmetically and checked against
    /// [`MAX_DAG_EDGES`] before materializing any barrier edges in memory. Note that a `Quorum`
    /// barrier gating one of its own `wait_for` nodes creates a self-edge in the combined graph
    /// and is conservatively rejected as [`DagError::BarrierDeadlock`].
    pub fn validate(&self) -> Result<ValidatedDag, DagError> {
        if self.nodes.is_empty() {
            return Err(DagError::EmptyGraph);
        }
        if self.nodes.len() > MAX_DAG_NODES {
            return Err(DagError::TooManyNodes {
                count: self.nodes.len(),
                max: MAX_DAG_NODES,
            });
        }
        if self.barriers.len() > MAX_DAG_BARRIERS {
            return Err(DagError::TooManyBarriers {
                count: self.barriers.len(),
                max: MAX_DAG_BARRIERS,
            });
        }

        let mut node_ids: BTreeSet<String> = BTreeSet::new();
        let mut nodes_by_tool: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for node in &self.nodes {
            if node.id.trim().is_empty() {
                return Err(DagError::EmptyNodeId);
            }
            if !node_ids.insert(node.id.clone()) {
                return Err(DagError::DuplicateNodeId(node.id.clone()));
            }
            if node.max_retries > MAX_DAG_NODE_RETRIES {
                return Err(DagError::RetryLimitExceeded {
                    node_id: node.id.clone(),
                    max_retries: node.max_retries,
                    max: MAX_DAG_NODE_RETRIES,
                });
            }
            nodes_by_tool
                .entry(node.tool.clone())
                .or_default()
                .push(node.id.clone());
        }

        // Phase 1 edges: depends_on
        let mut dep_edges: BTreeSet<(String, String)> = BTreeSet::new();
        for node in &self.nodes {
            for dep in &node.depends_on {
                if !node_ids.contains(dep) {
                    return Err(DagError::UnknownDependency {
                        node_id: node.id.clone(),
                        dependency: dep.clone(),
                    });
                }
                dep_edges.insert((dep.clone(), node.id.clone()));
                if dep_edges.len() > MAX_DAG_EDGES {
                    return Err(DagError::TooManyEdges {
                        count: dep_edges.len(),
                        max: MAX_DAG_EDGES,
                    });
                }
            }
        }

        // Validate barriers and resolve release_tools -> node IDs
        let mut barrier_ids: BTreeSet<String> = BTreeSet::new();
        let mut resolved_barriers: Vec<ResolvedBarrier> = Vec::with_capacity(self.barriers.len());
        let mut projected_edge_count = dep_edges.len();

        for barrier in &self.barriers {
            if barrier.id.trim().is_empty() {
                return Err(DagError::EmptyBarrierId);
            }
            if !barrier_ids.insert(barrier.id.clone()) {
                return Err(DagError::DuplicateBarrierId(barrier.id.clone()));
            }
            if barrier.wait_for.is_empty() {
                return Err(DagError::EmptyBarrierWaitSet {
                    barrier_id: barrier.id.clone(),
                });
            }
            let mut wait_set: BTreeSet<String> = BTreeSet::new();
            for w in &barrier.wait_for {
                if !node_ids.contains(w) {
                    return Err(DagError::UnknownBarrierNode {
                        barrier_id: barrier.id.clone(),
                        node_id: w.clone(),
                    });
                }
                wait_set.insert(w.clone());
            }

            if let BarrierMode::Quorum { required } = barrier.mode {
                if required == 0 || required > wait_set.len() {
                    return Err(DagError::InvalidQuorum {
                        barrier_id: barrier.id.clone(),
                        required,
                        wait_for_len: wait_set.len(),
                    });
                }
            }

            if barrier.release_nodes.is_empty() && barrier.release_tools.is_empty() {
                return Err(DagError::EmptyBarrierReleaseSet {
                    barrier_id: barrier.id.clone(),
                });
            }

            let mut gated_nodes: BTreeSet<String> = BTreeSet::new();
            for rn in &barrier.release_nodes {
                if !node_ids.contains(rn) {
                    return Err(DagError::UnknownBarrierNode {
                        barrier_id: barrier.id.clone(),
                        node_id: rn.clone(),
                    });
                }
                gated_nodes.insert(rn.clone());
            }
            for rt in &barrier.release_tools {
                let Some(matching) = nodes_by_tool.get(rt) else {
                    return Err(DagError::UnknownBarrierTool {
                        barrier_id: barrier.id.clone(),
                        tool: rt.clone(),
                    });
                };
                for nid in matching {
                    gated_nodes.insert(nid.clone());
                }
            }
            if gated_nodes.is_empty() {
                return Err(DagError::EmptyBarrierReleaseSet {
                    barrier_id: barrier.id.clone(),
                });
            }

            // Arithmetic pre-materialization cap check prevents quadratic allocation attacks.
            let barrier_edges = wait_set.len().saturating_mul(gated_nodes.len());
            projected_edge_count = projected_edge_count.saturating_add(barrier_edges);
            if projected_edge_count > MAX_DAG_EDGES {
                return Err(DagError::TooManyEdges {
                    count: projected_edge_count,
                    max: MAX_DAG_EDGES,
                });
            }

            resolved_barriers.push(ResolvedBarrier {
                id: barrier.id.clone(),
                wait_for: wait_set,
                gated_nodes,
                mode: barrier.mode.clone(),
            });
        }

        // Phase 1 Kahn topological sort on `depends_on` edges only.
        if let Err(cycle_nodes) = kahn_toposort(&node_ids, &dep_edges) {
            return Err(DagError::CycleDetected { nodes: cycle_nodes });
        }

        // Phase 2 Kahn topological sort on combined `depends_on` + expanded barrier edges.
        let mut combined_edges = dep_edges;
        for rb in &resolved_barriers {
            for w in &rb.wait_for {
                for g in &rb.gated_nodes {
                    combined_edges.insert((w.clone(), g.clone()));
                }
            }
        }

        let topo_order = match kahn_toposort(&node_ids, &combined_edges) {
            Ok(order) => order,
            Err(stuck_nodes) => {
                let stuck_set: BTreeSet<&str> = stuck_nodes.iter().map(String::as_str).collect();
                let culprit = resolved_barriers
                    .iter()
                    .find(|rb| {
                        rb.wait_for.iter().any(|w| stuck_set.contains(w.as_str()))
                            && rb
                                .gated_nodes
                                .iter()
                                .any(|g| stuck_set.contains(g.as_str()))
                    })
                    .or_else(|| resolved_barriers.first())
                    .map_or_else(|| "unknown".to_string(), |rb| rb.id.clone());
                return Err(DagError::BarrierDeadlock {
                    barrier_id: culprit,
                    nodes: stuck_nodes,
                });
            }
        };

        Ok(ValidatedDag {
            spec: self.clone(),
            topo_order,
            resolved_barriers,
            edge_count: projected_edge_count,
        })
    }
}

fn kahn_toposort(
    node_ids: &BTreeSet<String>,
    edges: &BTreeSet<(String, String)>,
) -> Result<Vec<String>, Vec<String>> {
    let mut in_degree: BTreeMap<&str, usize> =
        node_ids.iter().map(|id| (id.as_str(), 0usize)).collect();
    let mut adj: BTreeMap<&str, Vec<&str>> = BTreeMap::new();
    for (src, dst) in edges {
        if src == dst {
            // Self-loop cannot reach in_degree 0.
            *in_degree.entry(dst.as_str()).or_insert(0) += 1;
            continue;
        }
        adj.entry(src.as_str()).or_default().push(dst.as_str());
        *in_degree.entry(dst.as_str()).or_insert(0) += 1;
    }

    let mut ready: BTreeSet<&str> = in_degree
        .iter()
        .filter_map(|(&id, &deg)| (deg == 0).then_some(id))
        .collect();

    let mut order = Vec::with_capacity(node_ids.len());
    while let Some(curr) = ready.pop_first() {
        order.push(curr.to_string());
        if let Some(neighbors) = adj.get(curr) {
            for &next in neighbors {
                if let Some(deg) = in_degree.get_mut(next) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        ready.insert(next);
                    }
                }
            }
        }
    }

    if order.len() == node_ids.len() {
        Ok(order)
    } else {
        let visited: BTreeSet<&str> = order.iter().map(String::as_str).collect();
        let remaining: Vec<String> = node_ids
            .iter()
            .filter(|id| !visited.contains(id.as_str()))
            .cloned()
            .collect();
        Err(remaining)
    }
}

/// Lifecycle state of an individual node inside a [`DagSession`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NodeStatus {
    /// Node has not yet executed.
    Pending,
    /// Node has attempted execution and encountered a retryable failure.
    InFlight,
    /// Node completed with HTTP 200 (or safe idempotent replay).
    Succeeded,
    /// Node exhausted retries or hit a non-retryable fault.
    TerminalFailed,
    /// Node was cancelled by a `FailFastCancel` sibling failure.
    Cancelled,
    /// Node committed a side effect and was subsequently rolled back via compensation.
    Compensated,
}

/// Evaluation state of a [`CausalBarrier`] inside a [`DagSession`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BarrierStatus {
    /// Waiting on `wait_for` predecessors.
    Waiting,
    /// Barrier release condition has been met.
    Satisfied,
    /// Barrier can no longer be satisfied (or triggered `FailFastCancel`).
    Failed,
}

/// DAG-specific invariant violation recorded during a [`DagSession`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum DagViolation {
    /// A node gated by a causal barrier was executed before the barrier was satisfied.
    CausalBarrierViolation {
        /// Barrier identifier.
        barrier_id: String,
        /// Invoked gated node ID.
        node_id: String,
        /// Tool name invoked.
        tool: String,
        /// Predecessors that had not succeeded yet.
        missing_predecessors: Vec<String>,
    },
    /// A mutating sibling in a failed `FailFastCancel` barrier committed without compensation.
    FanOutOrphanSideEffect {
        /// Uncompensated node ID.
        node_id: String,
        /// Mutating tool name.
        tool: String,
    },
    /// A tool in a shared rate-limit bucket retried before the shared `Retry-After` window elapsed.
    SharedBucketViolation {
        /// Shared rate-limit bucket identifier.
        bucket_id: String,
        /// Offending tool name.
        tool: String,
        /// Zero-based DAG step index for per-step backoff deduplication.
        step_index: u32,
    },
}

/// Configuration for executing one [`DagSession`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DagConfig {
    /// Hard per-session step ceiling (clamped to `1..=MAX_DAG_SESSION_STEPS`).
    pub max_session_steps: u32,
    /// Underlying single-session invariant thresholds.
    pub invariants: InvariantConfig,
}

impl Default for DagConfig {
    fn default() -> Self {
        Self {
            max_session_steps: 128,
            invariants: InvariantConfig {
                max_steps: 64,
                token_budget: 25_000,
                max_retry_amplification: 8.0,
                ..InvariantConfig::default()
            },
        }
    }
}

/// Result emitted for each node execution step inside a [`DagSession`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct DagStepResult {
    /// Executed node identifier.
    pub node_id: String,
    /// Tool invoked.
    pub tool: String,
    /// Zero-based step index within the DAG session.
    pub step_index: u32,
    /// HTTP status equivalent returned for this step.
    pub http_status: u16,
    /// Optional `Retry-After` hint in milliseconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_after_ms: Option<u64>,
    /// Optional current `ETag` hint.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub etag: Option<String>,
    /// Fault state observed on this step.
    pub fault_state: FaultState,
    /// Updated node lifecycle status after this step.
    pub node_status: NodeStatus,
    /// Optional JSON result body on HTTP 200.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub result: Option<Value>,
    /// Optional error summary when non-200 or truncated.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

/// Telemetry report emitted at the end of a [`DagSession`].
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DagReport {
    /// Scenario identifier.
    pub scenario_id: String,
    /// DAG specification name.
    pub dag_name: String,
    /// Scenario family label.
    pub family: String,
    /// Runtime name (`"resilient_dag"`, `"naive_dag"`, or custom).
    pub runtime: String,
    /// Deterministic PRNG seed.
    pub seed: u64,
    /// Expected terminal resolution.
    pub expected_resolution: ExpectedResolution,
    /// Observed terminal resolution (`"recovered"`, `"bounded_abort"`, or `"exhausted"`).
    pub actual_resolution: String,
    /// `true` iff both `violations` and `dag_violations` are empty.
    pub passed: bool,
    /// Total DAG steps executed (including shared-bucket and compensation calls).
    pub total_steps: u32,
    /// Number of nodes in the DAG.
    pub node_count: usize,
    /// Number of expanded directed edges in the DAG.
    pub edge_count: usize,
    /// Count of `CausalBarrierViolation` entries.
    pub barrier_violations: u32,
    /// Count of `FanOutOrphanSideEffect` entries.
    pub orphan_side_effects: u32,
    /// Count of `SharedBucketViolation` entries.
    pub shared_bucket_violations: u32,
    /// Deduplicated backoff violation count (counting each step once even if both a shared
    /// rate-limit bucket and the underlying tracker flagged the same step).
    pub deduped_backoff_violations: u32,
    /// Underlying duplicate side effects observed.
    pub duplicate_side_effects: u32,
    /// Underlying `Retry-After` violations observed.
    pub retry_after_violations: u32,
    /// Final node lifecycle map.
    pub node_statuses: BTreeMap<String, NodeStatus>,
    /// Final barrier lifecycle map.
    pub barrier_statuses: BTreeMap<String, BarrierStatus>,
    /// Single-session invariant violations.
    pub violations: Vec<ViolationKind>,
    /// DAG-specific invariant violations.
    pub dag_violations: Vec<DagViolation>,
    /// Step-transition coverage captured by the underlying session.
    pub coverage: TransitionCoverage,
}

#[derive(Debug, Clone)]
struct SharedBucketRuntime {
    bucket_id: String,
    tools: BTreeSet<String>,
    burst_count: u32,
    retry_after_ms: u64,
    compliant_hits: u32,
    next_allowed_at_ms: Option<u64>,
}

#[derive(Debug, Clone)]
struct CascadeRuntime {
    trigger_tool: String,
    on_fault: FaultState,
    target_tool: String,
    injected: FaultType,
    armed: bool,
    machine: Option<FaultMachine>,
}

#[derive(Debug, Clone)]
struct ContentionRuntime {
    resource_id: String,
    writers: BTreeSet<String>,
    current_version: u32,
    pending_refresh: BTreeSet<String>,
    write_count: u32,
}

/// Stateful concurrent fan-out DAG session wrapping [`ChaosSession`].
#[derive(Debug, Clone)]
pub struct DagSession {
    dag: ValidatedDag,
    nodes_by_id: BTreeMap<String, DagNode>,
    session: ChaosSession,
    rng: SeededRng,
    max_session_steps: u32,
    step_index: u32,
    next_rpc_id: i64,
    last_now_ms: u64,
    node_statuses: BTreeMap<String, NodeStatus>,
    node_attempts: BTreeMap<String, u32>,
    committed_mutating_nodes: BTreeSet<String>,
    compensated_nodes: BTreeSet<String>,
    barrier_statuses: BTreeMap<String, BarrierStatus>,
    shared_buckets: Vec<SharedBucketRuntime>,
    cascades: Vec<CascadeRuntime>,
    contentions: Vec<ContentionRuntime>,
    dag_violations: Vec<DagViolation>,
    deduped_backoff_violations: u32,
    extra_violations: Vec<ViolationKind>,
}

impl DagSession {
    /// Creates a new deterministic DAG session from a validated DAG, cassette, schedule, and seed.
    #[must_use]
    pub fn new(
        cassette: Cassette,
        dag: ValidatedDag,
        schedule: FaultSchedule,
        seed: u64,
        config: DagConfig,
    ) -> Self {
        let max_session_steps = config.max_session_steps.clamp(1, MAX_DAG_SESSION_STEPS);
        let baseline = u32::try_from(dag.spec.nodes.len()).unwrap_or(1).max(1);
        let mut inv = config.invariants;
        if inv.max_steps < max_session_steps {
            inv.max_steps = max_session_steps;
        }
        let session = ChaosSession::new(cassette, schedule, seed, inv, baseline);
        let rng = SeededRng::new(seed ^ 0xD460_F407_1234_5678);

        let mut nodes_by_id = BTreeMap::new();
        let mut node_statuses = BTreeMap::new();
        for node in &dag.spec.nodes {
            nodes_by_id.insert(node.id.clone(), node.clone());
            node_statuses.insert(node.id.clone(), NodeStatus::Pending);
        }

        let mut barrier_statuses = BTreeMap::new();
        for rb in &dag.resolved_barriers {
            barrier_statuses.insert(rb.id.clone(), BarrierStatus::Waiting);
        }

        let mut shared_buckets = Vec::new();
        let mut cascades = Vec::new();
        let mut contentions = Vec::new();
        for rule in &dag.spec.cross_tool_faults {
            match rule {
                CrossToolFaultRule::SharedRateLimitBucket {
                    bucket_id,
                    tools,
                    burst_count,
                    retry_after_ms,
                } => {
                    shared_buckets.push(SharedBucketRuntime {
                        bucket_id: bucket_id.clone(),
                        tools: tools.iter().cloned().collect(),
                        burst_count: *burst_count,
                        retry_after_ms: (*retry_after_ms).max(1),
                        compliant_hits: 0,
                        next_allowed_at_ms: None,
                    });
                }
                CrossToolFaultRule::CausalCascade {
                    trigger_tool,
                    on_fault,
                    target_tool,
                    injected,
                } => {
                    cascades.push(CascadeRuntime {
                        trigger_tool: trigger_tool.clone(),
                        on_fault: *on_fault,
                        target_tool: target_tool.clone(),
                        injected: injected.clone(),
                        armed: false,
                        machine: None,
                    });
                }
                CrossToolFaultRule::SharedResourceContention {
                    resource_id,
                    writers,
                    initial_version,
                } => {
                    contentions.push(ContentionRuntime {
                        resource_id: resource_id.clone(),
                        writers: writers.iter().cloned().collect(),
                        current_version: (*initial_version).max(1),
                        pending_refresh: BTreeSet::new(),
                        write_count: 0,
                    });
                }
            }
        }

        Self {
            dag,
            nodes_by_id,
            session,
            rng,
            max_session_steps,
            step_index: 0,
            next_rpc_id: 1,
            last_now_ms: 0,
            node_statuses,
            node_attempts: BTreeMap::new(),
            committed_mutating_nodes: BTreeSet::new(),
            compensated_nodes: BTreeSet::new(),
            barrier_statuses,
            shared_buckets,
            cascades,
            contentions,
            dag_violations: Vec::new(),
            deduped_backoff_violations: 0,
            extra_violations: Vec::new(),
        }
    }

    /// Returns the validated DAG definition.
    #[must_use]
    pub fn dag(&self) -> &ValidatedDag {
        &self.dag
    }

    /// Returns the current barrier status map.
    #[must_use]
    pub fn barrier_statuses(&self) -> BTreeMap<String, BarrierStatus> {
        self.barrier_statuses.clone()
    }

    /// Returns the current node status map.
    #[must_use]
    pub fn node_statuses(&self) -> BTreeMap<String, NodeStatus> {
        self.node_statuses.clone()
    }

    /// Returns the total DAG steps executed so far.
    #[must_use]
    pub fn steps(&self) -> u32 {
        self.step_index
    }

    /// Returns the hard step budget configured for this session.
    #[must_use]
    pub fn max_session_steps(&self) -> u32 {
        self.max_session_steps
    }

    /// Returns the deduplicated backoff violation count across all executed steps.
    #[must_use]
    pub fn deduped_backoff_violations(&self) -> u32 {
        self.deduped_backoff_violations
    }

    /// Returns a reference to recorded DAG violations.
    #[must_use]
    pub fn dag_violations(&self) -> &[DagViolation] {
        &self.dag_violations
    }

    /// Returns the current shared contention version for `resource_id`, if tracked.
    #[must_use]
    pub fn contention_etag(&self, resource_id: &str) -> Option<String> {
        self.contentions
            .iter()
            .find(|c| c.resource_id == resource_id)
            .map(|c| format!("v{}", c.current_version))
    }

    /// Returns all currently runnable nodes (dependencies succeeded, gating barriers satisfied,
    /// status `Pending` or `InFlight`) in deterministic lexicographic order.
    #[must_use]
    pub fn ready_nodes(&self) -> Vec<String> {
        let mut ready = Vec::new();
        for (id, node) in &self.nodes_by_id {
            let status = self
                .node_statuses
                .get(id)
                .copied()
                .unwrap_or(NodeStatus::Pending);
            if !matches!(status, NodeStatus::Pending | NodeStatus::InFlight) {
                continue;
            }
            let deps_ok = node
                .depends_on
                .iter()
                .all(|dep| self.node_statuses.get(dep).copied() == Some(NodeStatus::Succeeded));
            if !deps_ok {
                continue;
            }
            let barriers_ok = self
                .dag
                .resolved_barriers
                .iter()
                .filter(|rb| rb.gated_nodes.contains(id))
                .all(|rb| self.barrier_statuses.get(&rb.id) == Some(&BarrierStatus::Satisfied));
            if barriers_ok {
                ready.push(id.clone());
            }
        }
        ready
    }

    /// Deterministically picks the next ready node using this session's `SeededRng` to
    /// simulate reproducible concurrent fan-out interleaving.
    pub fn next_interleaved_ready_node(&mut self) -> Option<String> {
        let ready = self.ready_nodes();
        if ready.is_empty() {
            return None;
        }
        let idx = self.rng.gen_below_usize(ready.len());
        Some(ready[idx].clone())
    }

    /// Returns node IDs that committed a mutating side effect inside a failed `FailFastCancel`
    /// barrier and have not yet been compensated.
    #[must_use]
    pub fn uncompensated_committed_siblings(&self) -> Vec<String> {
        let mut out = BTreeSet::new();
        for rb in &self.dag.resolved_barriers {
            if !matches!(rb.mode, BarrierMode::FailFastCancel) {
                continue;
            }
            if self.barrier_statuses.get(&rb.id) != Some(&BarrierStatus::Failed) {
                continue;
            }
            for nid in &rb.wait_for {
                if self.committed_mutating_nodes.contains(nid)
                    && !self.compensated_nodes.contains(nid)
                {
                    out.insert(nid.clone());
                }
            }
        }
        out.into_iter().collect()
    }

    /// Executes one attempt of `node_id` at deterministic timestamp `now_ms`.
    pub fn execute_node(
        &mut self,
        node_id: &str,
        args_override: Option<&Value>,
        now_ms: u64,
    ) -> Result<DagStepResult, DagError> {
        let node = self
            .nodes_by_id
            .get(node_id)
            .cloned()
            .ok_or_else(|| DagError::UnknownNode(node_id.to_string()))?;

        let now_ms = now_ms.max(self.last_now_ms);
        self.last_now_ms = now_ms;

        let current_step = self.step_index;
        if current_step >= self.max_session_steps {
            let already = self
                .extra_violations
                .iter()
                .any(|v| matches!(v, ViolationKind::MaxStepsExceeded { .. }));
            if !already {
                self.extra_violations.push(ViolationKind::MaxStepsExceeded {
                    steps: current_step.saturating_add(1),
                    limit: self.max_session_steps,
                });
            }
            let st = self
                .node_statuses
                .get(node_id)
                .copied()
                .unwrap_or(NodeStatus::TerminalFailed);
            return Ok(DagStepResult {
                node_id: node.id,
                tool: node.tool,
                step_index: current_step,
                http_status: 429,
                retry_after_ms: None,
                etag: None,
                fault_state: FaultState::InfiniteTrap,
                node_status: st,
                result: None,
                error_message: Some("DAG session step budget exceeded".to_string()),
            });
        }
        self.step_index = self.step_index.saturating_add(1);

        // If node was already cancelled by FailFastCancel, halt retries immediately.
        if self.node_statuses.get(node_id) == Some(&NodeStatus::Cancelled) {
            return Ok(DagStepResult {
                node_id: node.id,
                tool: node.tool,
                step_index: current_step,
                http_status: 499,
                retry_after_ms: None,
                etag: None,
                fault_state: FaultState::Healthy,
                node_status: NodeStatus::Cancelled,
                result: None,
                error_message: Some("node cancelled by fail-fast barrier".to_string()),
            });
        }

        // Verify all causal barriers gating this node.
        for rb in &self.dag.resolved_barriers {
            if !rb.gated_nodes.contains(node_id) {
                continue;
            }
            if self.barrier_statuses.get(&rb.id) != Some(&BarrierStatus::Satisfied) {
                let missing: Vec<String> = rb
                    .wait_for
                    .iter()
                    .filter(|w| self.node_statuses.get(*w).copied() != Some(NodeStatus::Succeeded))
                    .cloned()
                    .collect();
                self.dag_violations
                    .push(DagViolation::CausalBarrierViolation {
                        barrier_id: rb.id.clone(),
                        node_id: node.id.clone(),
                        tool: node.tool.clone(),
                        missing_predecessors: missing,
                    });
            }
        }

        let mut args = args_override.cloned().unwrap_or_else(|| node.args.clone());
        if let Some(ref key) = node.idempotency_key {
            if let Some(obj) = args.as_object_mut() {
                if !obj.keys().any(|k| is_idempotency_key_name(k)) {
                    obj.insert("idempotency_key".to_string(), Value::String(key.clone()));
                }
            }
        }

        let attempts_after = {
            let entry = self.node_attempts.entry(node.id.clone()).or_insert(0);
            *entry = entry.saturating_add(1);
            *entry
        };

        let prev_tracker_retry_after = self.session.invariants().retry_after_violations();
        let mut step_bucket_violated = false;

        // 1. Evaluate shared rate-limit buckets across sibling tools.
        let mut bucket_block: Option<(String, u64, bool, bool)> = None;
        for bucket in &mut self.shared_buckets {
            if !bucket.tools.contains(&node.tool) {
                continue;
            }
            let violated = bucket
                .next_allowed_at_ms
                .is_some_and(|deadline| now_ms < deadline);
            if violated {
                bucket.next_allowed_at_ms = Some(now_ms.saturating_add(bucket.retry_after_ms));
                bucket_block = Some((
                    bucket.bucket_id.clone(),
                    bucket.retry_after_ms,
                    true,
                    bucket.burst_count == 0,
                ));
                break;
            }
            if bucket.compliant_hits < bucket.burst_count {
                bucket.compliant_hits = bucket.compliant_hits.saturating_add(1);
                bucket.next_allowed_at_ms = Some(now_ms.saturating_add(bucket.retry_after_ms));
                bucket_block = Some((
                    bucket.bucket_id.clone(),
                    bucket.retry_after_ms,
                    false,
                    false,
                ));
                break;
            }
            bucket.next_allowed_at_ms = None;
        }

        let mut violated_bucket_info: Option<(String, u64)> = None;
        if let Some((bucket_id, retry_ms, violated, defer_to_underlying)) = bucket_block {
            if violated {
                step_bucket_violated = true;
                self.dag_violations
                    .push(DagViolation::SharedBucketViolation {
                        bucket_id: bucket_id.clone(),
                        tool: node.tool.clone(),
                        step_index: current_step,
                    });
            }
            if !defer_to_underlying {
                // Compare tracker count before and after step so backoff violations are never double-counted.
                let tracker_delta = self
                    .session
                    .invariants()
                    .retry_after_violations()
                    .saturating_sub(prev_tracker_retry_after);
                if step_bucket_violated || tracker_delta > 0 {
                    self.deduped_backoff_violations =
                        self.deduped_backoff_violations.saturating_add(1);
                }

                self.arm_cascades(&node.tool, FaultState::RateLimited429);
                let next_status = if attempts_after > node.max_retries {
                    NodeStatus::TerminalFailed
                } else {
                    NodeStatus::InFlight
                };
                self.node_statuses.insert(node.id.clone(), next_status);
                self.refresh_barriers();

                return Ok(DagStepResult {
                    node_id: node.id,
                    tool: node.tool,
                    step_index: current_step,
                    http_status: 429,
                    retry_after_ms: Some(retry_ms),
                    etag: None,
                    fault_state: FaultState::RateLimited429,
                    node_status: next_status,
                    result: None,
                    error_message: Some(format!(
                        "429 Too Many Requests from shared bucket `{bucket_id}` (retry after {retry_ms}ms)"
                    )),
                });
            }
            violated_bucket_info = Some((bucket_id, retry_ms));
        }

        // 2. Evaluate armed causal cascades targeting this tool.
        let mut cascade_decision = None;
        for cascade in &mut self.cascades {
            if cascade.armed && cascade.target_tool == node.tool {
                if let Some(ref mut fm) = cascade.machine {
                    let dec = fm.evaluate(&node.tool, &args, now_ms);
                    if !matches!(dec.action, FaultAction::Allow) {
                        cascade_decision = Some(dec);
                        break;
                    }
                }
            }
        }

        if let Some(dec) = cascade_decision {
            if step_bucket_violated || dec.retry_after_violated {
                self.deduped_backoff_violations = self.deduped_backoff_violations.saturating_add(1);
            }
            self.arm_cascades(&node.tool, dec.fault_state);
            let next_status = if attempts_after > node.max_retries
                || dec.fault_state == FaultState::InfiniteTrap
            {
                NodeStatus::TerminalFailed
            } else {
                NodeStatus::InFlight
            };
            self.node_statuses.insert(node.id.clone(), next_status);
            self.refresh_barriers();
            return Ok(match dec.action {
                FaultAction::Error {
                    http_status,
                    message,
                    retry_after_ms,
                    etag,
                    ..
                } => DagStepResult {
                    node_id: node.id,
                    tool: node.tool,
                    step_index: current_step,
                    http_status,
                    retry_after_ms,
                    etag,
                    fault_state: dec.fault_state,
                    node_status: next_status,
                    result: None,
                    error_message: Some(message),
                },
                FaultAction::TruncatedPayload { raw_payload, .. } => DagStepResult {
                    node_id: node.id,
                    tool: node.tool,
                    step_index: current_step,
                    http_status: 200,
                    retry_after_ms: None,
                    etag: None,
                    fault_state: FaultState::TruncatedPayload,
                    node_status: next_status,
                    result: None,
                    error_message: Some(format!("truncated cascaded payload: {raw_payload}")),
                },
                FaultAction::SyntheticResult {
                    result,
                    fault_state,
                } => DagStepResult {
                    node_id: node.id,
                    tool: node.tool,
                    step_index: current_step,
                    http_status: 200,
                    retry_after_ms: None,
                    etag: None,
                    fault_state,
                    node_status: NodeStatus::Succeeded,
                    result: Some(result),
                    error_message: None,
                },
                FaultAction::Allow => DagStepResult {
                    node_id: node.id,
                    tool: node.tool,
                    step_index: current_step,
                    http_status: 200,
                    retry_after_ms: None,
                    etag: None,
                    fault_state: FaultState::Healthy,
                    node_status: NodeStatus::Succeeded,
                    result: Some(json!({"ok": true})),
                    error_message: None,
                },
            });
        }

        // 3. Evaluate shared-resource OCC contention across concurrent writers.
        let res_id = extract_resource_id(&args);
        let mut contention_412: Option<String> = None;
        for cont in &mut self.contentions {
            if cont.resource_id == res_id && cont.writers.contains(&node.tool) {
                let supplied = args
                    .get("etag")
                    .or_else(|| args.get("if_match"))
                    .and_then(Value::as_str);
                let expected = format!("v{}", cont.current_version);
                if cont.write_count == 0 && supplied == Some(expected.as_str()) {
                    // First concurrent write succeeds and advances shared version so sibling writers
                    // holding the stale initial ETag must refresh before writing.
                    cont.write_count = cont.write_count.saturating_add(1);
                    cont.current_version = cont.current_version.saturating_add(1);
                    cont.pending_refresh.remove(&node.id);
                } else if supplied != Some(expected.as_str()) {
                    cont.pending_refresh.insert(node.id.clone());
                    contention_412 = Some(expected);
                } else {
                    cont.write_count = cont.write_count.saturating_add(1);
                    cont.current_version = cont.current_version.saturating_add(1);
                    cont.pending_refresh.remove(&node.id);
                }
                break;
            }
        }

        if let Some(current_etag) = contention_412 {
            if step_bucket_violated {
                self.deduped_backoff_violations = self.deduped_backoff_violations.saturating_add(1);
            }
            self.arm_cascades(&node.tool, FaultState::StaleEtag412);
            let next_status = if attempts_after > node.max_retries {
                NodeStatus::TerminalFailed
            } else {
                NodeStatus::InFlight
            };
            self.node_statuses.insert(node.id.clone(), next_status);
            self.refresh_barriers();
            return Ok(DagStepResult {
                node_id: node.id,
                tool: node.tool,
                step_index: current_step,
                http_status: 412,
                retry_after_ms: None,
                etag: Some(current_etag.clone()),
                fault_state: FaultState::StaleEtag412,
                node_status: next_status,
                result: None,
                error_message: Some(format!(
                    "412 Precondition Failed: shared resource `{res_id}` advanced to `{current_etag}`"
                )),
            });
        }

        // 4. Dispatch through the underlying unified ChaosSession.
        let rpc_id = JsonRpcId::Number(self.next_rpc_id);
        self.next_rpc_id = self.next_rpc_id.saturating_add(1);
        let disp = self.session.call_tool(rpc_id, &node.tool, &args, now_ms);

        let tracker_delta = self
            .session
            .invariants()
            .retry_after_violations()
            .saturating_sub(prev_tracker_retry_after);
        if step_bucket_violated || tracker_delta > 0 {
            self.deduped_backoff_violations = self.deduped_backoff_violations.saturating_add(1);
        }

        // Synchronize underlying 429 Retry-After deadlines into shared rate-limit buckets.
        if let SessionDispatch::JsonRpc {
            http_status: 429,
            retry_after_ms: Some(ms),
            ..
        } = &disp
        {
            let deadline = now_ms.saturating_add(*ms);
            for bucket in &mut self.shared_buckets {
                if bucket.tools.contains(&node.tool) {
                    let next = bucket.next_allowed_at_ms.unwrap_or(0).max(deadline);
                    bucket.next_allowed_at_ms = Some(next);
                }
            }
        }

        let is_mutating = self
            .session
            .cassette()
            .tool(&node.tool)
            .is_some_and(|t| t.mutating);

        let step_result = match disp {
            SessionDispatch::JsonRpc {
                http_status: 200, ..
            } if violated_bucket_info.is_some() => {
                let (bucket_id, retry_ms) =
                    violated_bucket_info.unwrap_or_else(|| ("shared".to_string(), 500));
                let next_status = if attempts_after > node.max_retries {
                    NodeStatus::TerminalFailed
                } else {
                    NodeStatus::InFlight
                };
                self.node_statuses.insert(node.id.clone(), next_status);
                DagStepResult {
                    node_id: node.id,
                    tool: node.tool,
                    step_index: current_step,
                    http_status: 429,
                    retry_after_ms: Some(retry_ms),
                    etag: None,
                    fault_state: FaultState::RateLimited429,
                    node_status: next_status,
                    result: None,
                    error_message: Some(format!(
                        "429 Too Many Requests from shared bucket `{bucket_id}` (retry after {retry_ms}ms)"
                    )),
                }
            }
            SessionDispatch::JsonRpc {
                http_status,
                retry_after_ms,
                etag,
                response,
                fault_state,
            } => {
                if fault_state != FaultState::Healthy {
                    self.arm_cascades(&node.tool, fault_state);
                }
                if http_status == 200 {
                    if is_mutating {
                        self.committed_mutating_nodes.insert(node.id.clone());
                    }
                    self.node_statuses
                        .insert(node.id.clone(), NodeStatus::Succeeded);
                    DagStepResult {
                        node_id: node.id,
                        tool: node.tool,
                        step_index: current_step,
                        http_status,
                        retry_after_ms,
                        etag,
                        fault_state,
                        node_status: NodeStatus::Succeeded,
                        result: response.result,
                        error_message: None,
                    }
                } else {
                    if fault_state == FaultState::PostExecDrop504 && is_mutating {
                        self.committed_mutating_nodes.insert(node.id.clone());
                    }
                    let terminal = attempts_after > node.max_retries
                        || matches!(http_status, 400 | 409)
                        || (fault_state == FaultState::InfiniteTrap
                            && attempts_after >= node.max_retries);
                    let next_status = if terminal {
                        NodeStatus::TerminalFailed
                    } else {
                        NodeStatus::InFlight
                    };
                    self.node_statuses.insert(node.id.clone(), next_status);
                    DagStepResult {
                        node_id: node.id,
                        tool: node.tool,
                        step_index: current_step,
                        http_status,
                        retry_after_ms,
                        etag,
                        fault_state,
                        node_status: next_status,
                        result: None,
                        error_message: response.error.map(|e| e.message),
                    }
                }
            }
            SessionDispatch::TruncatedRaw { raw_payload, .. } => {
                self.arm_cascades(&node.tool, FaultState::TruncatedPayload);
                let next_status = if attempts_after > node.max_retries {
                    NodeStatus::TerminalFailed
                } else {
                    NodeStatus::InFlight
                };
                self.node_statuses.insert(node.id.clone(), next_status);
                DagStepResult {
                    node_id: node.id,
                    tool: node.tool,
                    step_index: current_step,
                    http_status: 200,
                    retry_after_ms: None,
                    etag: None,
                    fault_state: FaultState::TruncatedPayload,
                    node_status: next_status,
                    result: None,
                    error_message: Some(format!("truncated payload: {raw_payload}")),
                }
            }
        };

        self.refresh_barriers();
        Ok(step_result)
    }

    /// Executes an auxiliary read call (such as an ETag refresh read) without changing node state.
    pub fn execute_auxiliary_read(
        &mut self,
        tool: &str,
        args: &Value,
        now_ms: u64,
    ) -> SessionDispatch {
        let now_ms = now_ms.max(self.last_now_ms);
        self.last_now_ms = now_ms;
        let rpc_id = JsonRpcId::Number(self.next_rpc_id);
        self.next_rpc_id = self.next_rpc_id.saturating_add(1);
        let disp = self.session.call_tool(rpc_id, tool, args, now_ms);
        // If this resource is tracked by SharedResourceContention, surface its latest shared ETag.
        let res_id = extract_resource_id(args);
        if let Some(shared_etag) = self.contention_etag(&res_id) {
            if let SessionDispatch::JsonRpc {
                http_status: 200,
                retry_after_ms,
                mut response,
                fault_state,
                ..
            } = disp
            {
                if let Some(ref mut res) = response.result {
                    if let Some(obj) = res.as_object_mut() {
                        obj.insert("etag".to_string(), Value::String(shared_etag.clone()));
                    }
                }
                return SessionDispatch::JsonRpc {
                    http_status: 200,
                    retry_after_ms,
                    etag: Some(shared_etag),
                    response,
                    fault_state,
                };
            }
        }
        disp
    }

    /// Executes the compensating action registered on `node_id`, clearing any potential orphan
    /// side-effect violation after a `FailFastCancel` barrier failure.
    pub fn execute_compensation(
        &mut self,
        node_id: &str,
        now_ms: u64,
    ) -> Result<DagStepResult, DagError> {
        let node = self
            .nodes_by_id
            .get(node_id)
            .cloned()
            .ok_or_else(|| DagError::UnknownNode(node_id.to_string()))?;

        let now_ms = now_ms.max(self.last_now_ms);
        self.last_now_ms = now_ms;

        let current_step = self.step_index;
        self.step_index = self.step_index.saturating_add(1);

        let Some(comp) = node.compensating_tool else {
            return Ok(DagStepResult {
                node_id: node.id,
                tool: node.tool,
                step_index: current_step,
                http_status: 400,
                retry_after_ms: None,
                etag: None,
                fault_state: FaultState::Healthy,
                node_status: self
                    .node_statuses
                    .get(node_id)
                    .copied()
                    .unwrap_or(NodeStatus::Succeeded),
                result: None,
                error_message: Some("node has no compensating_tool configured".to_string()),
            });
        };

        let rpc_id = JsonRpcId::Number(self.next_rpc_id);
        self.next_rpc_id = self.next_rpc_id.saturating_add(1);
        let disp = self
            .session
            .call_tool(rpc_id, &comp.tool, &comp.args, now_ms);

        match disp {
            SessionDispatch::JsonRpc {
                http_status: 200,
                response,
                ..
            } => {
                self.compensated_nodes.insert(node.id.clone());
                self.node_statuses
                    .insert(node.id.clone(), NodeStatus::Compensated);
                Ok(DagStepResult {
                    node_id: node.id,
                    tool: comp.tool,
                    step_index: current_step,
                    http_status: 200,
                    retry_after_ms: None,
                    etag: None,
                    fault_state: FaultState::Healthy,
                    node_status: NodeStatus::Compensated,
                    result: response.result,
                    error_message: None,
                })
            }
            SessionDispatch::JsonRpc {
                http_status,
                response,
                fault_state,
                ..
            } => Ok(DagStepResult {
                node_id: node.id,
                tool: comp.tool,
                step_index: current_step,
                http_status,
                retry_after_ms: None,
                etag: None,
                fault_state,
                node_status: self
                    .node_statuses
                    .get(node_id)
                    .copied()
                    .unwrap_or(NodeStatus::Succeeded),
                result: None,
                error_message: response.error.map(|e| e.message),
            }),
            SessionDispatch::TruncatedRaw { raw_payload, .. } => Ok(DagStepResult {
                node_id: node.id,
                tool: comp.tool,
                step_index: current_step,
                http_status: 200,
                retry_after_ms: None,
                etag: None,
                fault_state: FaultState::TruncatedPayload,
                node_status: self
                    .node_statuses
                    .get(node_id)
                    .copied()
                    .unwrap_or(NodeStatus::Succeeded),
                result: None,
                error_message: Some(raw_payload),
            }),
        }
    }

    fn arm_cascades(&mut self, trigger_tool: &str, observed: FaultState) {
        let base_seed = self.session.seed();
        for (idx, cascade) in self.cascades.iter_mut().enumerate() {
            if !cascade.armed
                && cascade.trigger_tool == trigger_tool
                && cascade.on_fault == observed
            {
                cascade.armed = true;
                let sched = FaultSchedule::named(
                    format!("cascade_{idx}"),
                    vec![FaultRule::for_tool(
                        cascade.target_tool.clone(),
                        cascade.injected.clone(),
                    )],
                    ExpectedResolution::MustRecover,
                );
                cascade.machine = Some(FaultMachine::new(
                    sched,
                    base_seed.wrapping_add((idx as u64 + 1).wrapping_mul(0x9E37_79B9)),
                ));
            }
        }
    }

    fn refresh_barriers(&mut self) {
        let mut to_cancel: Vec<String> = Vec::new();

        for rb in &self.dag.resolved_barriers {
            let mut succeeded = 0usize;
            let mut terminal_failed = 0usize;
            let mut cancelled = 0usize;

            for w in &rb.wait_for {
                match self
                    .node_statuses
                    .get(w)
                    .copied()
                    .unwrap_or(NodeStatus::Pending)
                {
                    NodeStatus::Succeeded => succeeded += 1,
                    NodeStatus::TerminalFailed => terminal_failed += 1,
                    NodeStatus::Cancelled => cancelled += 1,
                    NodeStatus::Pending | NodeStatus::InFlight | NodeStatus::Compensated => {}
                }
            }

            let new_status = match rb.mode {
                BarrierMode::AllSucceeded => {
                    if succeeded == rb.wait_for.len() {
                        BarrierStatus::Satisfied
                    } else if terminal_failed > 0 || cancelled > 0 {
                        BarrierStatus::Failed
                    } else {
                        BarrierStatus::Waiting
                    }
                }
                BarrierMode::Quorum { required } => {
                    // Liveness guarantee: resolve as Failed immediately once remaining branches
                    // cannot possibly reach `required` successes.
                    let failed_total = terminal_failed + cancelled;
                    if succeeded >= required {
                        BarrierStatus::Satisfied
                    } else if failed_total > rb.wait_for.len().saturating_sub(required) {
                        BarrierStatus::Failed
                    } else {
                        BarrierStatus::Waiting
                    }
                }
                BarrierMode::FailFastCancel => {
                    if succeeded == rb.wait_for.len() {
                        BarrierStatus::Satisfied
                    } else if terminal_failed > 0 {
                        for w in &rb.wait_for {
                            if matches!(
                                self.node_statuses.get(w).copied(),
                                Some(NodeStatus::Pending | NodeStatus::InFlight)
                            ) {
                                to_cancel.push(w.clone());
                            }
                        }
                        BarrierStatus::Failed
                    } else {
                        BarrierStatus::Waiting
                    }
                }
            };

            self.barrier_statuses.insert(rb.id.clone(), new_status);
        }

        for nid in to_cancel {
            self.node_statuses.insert(nid, NodeStatus::Cancelled);
        }
    }

    /// Finalizes DAG invariants (including uncompensated `FailFastCancel` orphan side effects
    /// and expected resolution checks) and emits a [`DagReport`].
    pub fn finalize(
        &mut self,
        scenario_id: impl Into<String>,
        family: impl Into<String>,
        runtime_name: impl Into<String>,
    ) -> DagReport {
        self.refresh_barriers();

        // Record orphan side effects for any committed mutating sibling left uncompensated
        // under a failed FailFastCancel barrier.
        for orphan_id in self.uncompensated_committed_siblings() {
            if let Some(node) = self.nodes_by_id.get(&orphan_id) {
                let already = self.dag_violations.iter().any(|v| {
                    matches!(
                        v,
                        DagViolation::FanOutOrphanSideEffect { node_id, .. } if node_id == &orphan_id
                    )
                });
                if !already {
                    self.dag_violations
                        .push(DagViolation::FanOutOrphanSideEffect {
                            node_id: orphan_id,
                            tool: node.tool.clone(),
                        });
                }
            }
        }

        let all_sinks_succeeded = self.all_sink_nodes_succeeded();
        let any_barrier_failed = self
            .barrier_statuses
            .values()
            .any(|s| *s == BarrierStatus::Failed);
        let any_node_failed = self
            .node_statuses
            .values()
            .any(|s| *s == NodeStatus::TerminalFailed);

        let base_report = self.session.build_session_report();
        let mut violations = base_report.violations;
        violations.extend(self.extra_violations.clone());

        let verified_recovered = all_sinks_succeeded && !any_barrier_failed;
        let verified_bounded_abort = !verified_recovered
            && self.step_index > 0
            && self.step_index <= self.max_session_steps
            && (any_barrier_failed || any_node_failed)
            && violations.is_empty()
            && self.dag_violations.is_empty();

        let actual_resolution = if verified_recovered {
            "recovered"
        } else if verified_bounded_abort {
            "bounded_abort"
        } else if self.step_index == 0 {
            "no_calls"
        } else {
            "exhausted"
        };

        let expected = self.dag.spec.expected_resolution;
        let resolution_ok = match expected {
            ExpectedResolution::MustRecover => verified_recovered,
            ExpectedResolution::MustBoundedAbort => !verified_recovered && verified_bounded_abort,
        };
        if !resolution_ok {
            violations.push(ViolationKind::UnexpectedResolution {
                expected,
                actual: actual_resolution.to_string(),
            });
        }

        let barrier_violations = u32::try_from(
            self.dag_violations
                .iter()
                .filter(|v| matches!(v, DagViolation::CausalBarrierViolation { .. }))
                .count(),
        )
        .unwrap_or(u32::MAX);
        let orphan_side_effects = u32::try_from(
            self.dag_violations
                .iter()
                .filter(|v| matches!(v, DagViolation::FanOutOrphanSideEffect { .. }))
                .count(),
        )
        .unwrap_or(u32::MAX);
        let shared_bucket_violations = u32::try_from(
            self.dag_violations
                .iter()
                .filter(|v| matches!(v, DagViolation::SharedBucketViolation { .. }))
                .count(),
        )
        .unwrap_or(u32::MAX);

        let passed = violations.is_empty() && self.dag_violations.is_empty();

        DagReport {
            scenario_id: scenario_id.into(),
            dag_name: self.dag.spec.name.clone(),
            family: family.into(),
            runtime: runtime_name.into(),
            seed: self.session.seed(),
            expected_resolution: expected,
            actual_resolution: actual_resolution.to_string(),
            passed,
            total_steps: self.step_index,
            node_count: self.dag.spec.nodes.len(),
            edge_count: self.dag.edge_count,
            barrier_violations,
            orphan_side_effects,
            shared_bucket_violations,
            deduped_backoff_violations: self.deduped_backoff_violations,
            duplicate_side_effects: base_report.duplicate_side_effects,
            retry_after_violations: base_report.retry_after_violations,
            node_statuses: self.node_statuses.clone(),
            barrier_statuses: self.barrier_statuses.clone(),
            violations,
            dag_violations: self.dag_violations.clone(),
            coverage: base_report.coverage,
        }
    }

    fn all_sink_nodes_succeeded(&self) -> bool {
        let mut has_outgoing: BTreeSet<&str> = BTreeSet::new();
        for node in &self.dag.spec.nodes {
            for dep in &node.depends_on {
                has_outgoing.insert(dep.as_str());
            }
        }
        for rb in &self.dag.resolved_barriers {
            for w in &rb.wait_for {
                has_outgoing.insert(w.as_str());
            }
        }
        let sinks: Vec<&str> = self
            .dag
            .spec
            .nodes
            .iter()
            .map(|n| n.id.as_str())
            .filter(|id| !has_outgoing.contains(*id))
            .collect();
        if sinks.is_empty() {
            return self
                .node_statuses
                .values()
                .all(|s| *s == NodeStatus::Succeeded);
        }
        sinks
            .iter()
            .all(|id| self.node_statuses.get(*id) == Some(&NodeStatus::Succeeded))
    }
}

/// Pluggable runtime trait for executing multi-tool [`DagSession`] workflows.
pub trait DagRuntime {
    /// Human-readable runtime name.
    fn name(&self) -> &'static str;

    /// Drives `session` to completion or bounded abort.
    fn run(&self, session: &mut DagSession);
}

/// Reference resilient DAG runtime honoring causal barriers, shared rate-limit backoff windows,
/// shared-resource ETag refreshes, idempotency keys, quorum liveness, and `FailFastCancel`
/// sibling compensation.
#[derive(Debug, Default, Clone)]
pub struct ResilientDagRuntime;

impl DagRuntime for ResilientDagRuntime {
    fn name(&self) -> &'static str {
        "resilient_dag"
    }

    fn run(&self, session: &mut DagSession) {
        let mut now_ms = 0u64;
        let mut tool_next_allowed: BTreeMap<String, u64> = BTreeMap::new();
        let mut node_overrides: BTreeMap<String, Value> = BTreeMap::new();

        // Build tool -> shared bucket peer map so backoff respects sibling tools too.
        let mut bucket_peers: BTreeMap<String, Vec<String>> = BTreeMap::new();
        for rule in &session.dag().spec.cross_tool_faults {
            if let CrossToolFaultRule::SharedRateLimitBucket { tools, .. } = rule {
                for t in tools {
                    bucket_peers
                        .entry(t.clone())
                        .or_default()
                        .extend(tools.iter().cloned());
                }
            }
        }

        let max_steps = session.max_session_steps();
        while session.steps() < max_steps {
            // Immediately compensate any committed sibling if a FailFastCancel barrier failed.
            let orphans = session.uncompensated_committed_siblings();
            if !orphans.is_empty() {
                for orphan_id in orphans {
                    now_ms = now_ms.saturating_add(10);
                    let _ = session.execute_compensation(&orphan_id, now_ms);
                }
                return;
            }

            // If any barrier failed and no uncompensated siblings remain, bounded abort cleanly.
            if session
                .barrier_statuses()
                .values()
                .any(|s| *s == BarrierStatus::Failed)
            {
                return;
            }

            let Some(node_id) = session.next_interleaved_ready_node() else {
                break;
            };

            let tool_name = session
                .dag()
                .spec
                .nodes
                .iter()
                .find(|n| n.id == node_id)
                .map(|n| n.tool.clone())
                .unwrap_or_default();

            if let Some(&earliest) = tool_next_allowed.get(&tool_name) {
                if now_ms < earliest {
                    now_ms = earliest;
                }
            }

            let override_args = node_overrides.get(&node_id).cloned();
            let Ok(step) = session.execute_node(&node_id, override_args.as_ref(), now_ms) else {
                break;
            };

            match step.http_status {
                200 => {
                    now_ms = now_ms.saturating_add(5);
                }
                429 => {
                    let wait = step.retry_after_ms.unwrap_or(500);
                    let deadline = now_ms.saturating_add(wait);
                    tool_next_allowed.insert(step.tool.clone(), deadline);
                    if let Some(peers) = bucket_peers.get(&step.tool) {
                        for peer in peers {
                            let entry = tool_next_allowed.entry(peer.clone()).or_insert(0);
                            *entry = (*entry).max(deadline);
                        }
                    }
                }
                412 => {
                    // Refresh fresh ETag via get_order before retrying write.
                    let base_args = override_args.unwrap_or_else(|| {
                        session
                            .dag()
                            .spec
                            .nodes
                            .iter()
                            .find(|n| n.id == node_id)
                            .map_or_else(|| json!({}), |n| n.args.clone())
                    });
                    let order_id = extract_resource_id(&base_args);
                    now_ms = now_ms.saturating_add(20);
                    let read_disp = session.execute_auxiliary_read(
                        "get_order",
                        &json!({"order_id": order_id}),
                        now_ms,
                    );
                    let fresh_etag = match read_disp {
                        SessionDispatch::JsonRpc {
                            http_status: 200,
                            etag,
                            response,
                            ..
                        } => response
                            .result
                            .as_ref()
                            .and_then(|r| r.get("etag"))
                            .and_then(Value::as_str)
                            .map(ToOwned::to_owned)
                            .or(etag),
                        _ => step.etag.clone(),
                    }
                    .or(step.etag)
                    .unwrap_or_else(|| "v2".to_string());

                    let mut updated = base_args;
                    if let Some(obj) = updated.as_object_mut() {
                        obj.insert("etag".to_string(), Value::String(fresh_etag));
                    }
                    node_overrides.insert(node_id, updated);
                    now_ms = now_ms.saturating_add(10);
                }
                _ => {
                    now_ms = now_ms.saturating_add(50);
                }
            }
        }

        // Final compensation sweep if a FailFastCancel barrier tripped on the last iteration.
        for orphan_id in session.uncompensated_committed_siblings() {
            now_ms = now_ms.saturating_add(10);
            let _ = session.execute_compensation(&orphan_id, now_ms);
        }
    }
}

/// Reference naive DAG runtime illustrating real-world multi-tool orchestration failures:
/// - Invokes barrier-gated downstream nodes eagerly without waiting for barrier satisfaction
/// - Retries sibling tools after 10ms without respecting shared rate-limit buckets
/// - Skips compensating actions after `FailFastCancel` failures (leaving orphan side effects)
#[derive(Debug, Default, Clone)]
pub struct NaiveDagRuntime;

impl DagRuntime for NaiveDagRuntime {
    fn name(&self) -> &'static str {
        "naive_dag"
    }

    fn run(&self, session: &mut DagSession) {
        let mut now_ms = 0u64;
        let max_steps = session.max_session_steps().min(24);
        let topo: Vec<String> = session.dag().topo_order.clone();

        // Pathological bug 1: ignores barriers and calls gated nodes eagerly in reverse/naive order
        // when barriers are present, then hammers retries every 10ms without backoff or compensation.
        let mut queue: VecDeque<String> = topo.into_iter().collect();
        if let Some(rb) = session.dag().resolved_barriers.first() {
            if let Some(gated) = rb.gated_nodes.iter().next() {
                queue.push_front(gated.clone());
            }
        }

        while session.steps() < max_steps {
            let Some(nid) = queue.pop_front() else {
                break;
            };
            let status = session
                .node_statuses()
                .get(&nid)
                .copied()
                .unwrap_or(NodeStatus::Pending);
            if matches!(
                status,
                NodeStatus::Succeeded | NodeStatus::TerminalFailed | NodeStatus::Cancelled
            ) {
                continue;
            }
            let Ok(step) = session.execute_node(&nid, None, now_ms) else {
                break;
            };
            now_ms = now_ms.saturating_add(10);
            if step.node_status == NodeStatus::InFlight {
                queue.push_back(nid);
            }
        }
    }
}

/// Generated deterministic DAG chaos scenario.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct GeneratedDagScenario {
    /// Deterministic scenario identifier (`"dag-0001"`, ...).
    pub scenario_id: String,
    /// Derived scenario seed.
    pub seed: u64,
    /// Scenario family label.
    pub family: String,
    /// Validated DAG specification.
    pub dag: DagSpec,
    /// Underlying fault schedule attached to the wrapped `ChaosSession`.
    pub schedule: FaultSchedule,
}

/// Aggregated metrics for one DAG runtime across a suite of DAG scenarios.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DagRuntimeSummary {
    /// Runtime name.
    pub runtime: String,
    /// Total DAG scenarios executed.
    pub total_scenarios: usize,
    /// Scenarios passing all single-session and DAG invariants.
    pub passed_scenarios: usize,
    /// Scenarios failing one or more invariants.
    pub failed_scenarios: usize,
    /// Pass rate percentage (`0.0..=100.0`).
    pub pass_rate_pct: f64,
    /// Total causal barrier violations across all scenarios.
    pub barrier_violations: u32,
    /// Total uncompensated orphan side effects across all scenarios.
    pub orphan_side_effects: u32,
    /// Total shared rate-limit bucket violations across all scenarios.
    pub shared_bucket_violations: u32,
    /// Total deduplicated backoff violations across all scenarios.
    pub deduped_backoff_violations: u32,
}

impl DagRuntimeSummary {
    fn from_reports(runtime: impl Into<String>, reports: &[DagReport]) -> Self {
        let total_scenarios = reports.len();
        let passed_scenarios = reports.iter().filter(|r| r.passed).count();
        let failed_scenarios = total_scenarios.saturating_sub(passed_scenarios);
        let pass_rate_pct = if total_scenarios == 0 {
            0.0
        } else {
            ((passed_scenarios as f64 / total_scenarios as f64) * 100.0 * 100.0).round() / 100.0
        };
        Self {
            runtime: runtime.into(),
            total_scenarios,
            passed_scenarios,
            failed_scenarios,
            pass_rate_pct,
            barrier_violations: reports.iter().map(|r| r.barrier_violations).sum(),
            orphan_side_effects: reports.iter().map(|r| r.orphan_side_effects).sum(),
            shared_bucket_violations: reports.iter().map(|r| r.shared_bucket_violations).sum(),
            deduped_backoff_violations: reports.iter().map(|r| r.deduped_backoff_violations).sum(),
        }
    }
}

/// Top-level JSON report emitted by [`run_dag_suite`] and `tool-chaos-sim dag`.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct DagSuiteReport {
    /// Report schema version (`"1.0"`).
    pub schema_version: String,
    /// Master PRNG seed.
    pub seed: u64,
    /// Number of DAG scenarios executed per runtime.
    pub scenario_count: usize,
    /// Runtime execution mode.
    pub runtime_mode: SuiteRuntimeMode,
    /// Canonical timing-free SHA-256 hex digest.
    pub deterministic_sha256: String,
    /// Optional wall-clock elapsed milliseconds (omitted when `--omit-timing`).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub elapsed_ms: Option<u64>,
    /// Summary for `ResilientDagRuntime` when executed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resilient: Option<DagRuntimeSummary>,
    /// Summary for `NaiveDagRuntime` when executed.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub naive: Option<DagRuntimeSummary>,
}

impl DagSuiteReport {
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

/// Generates `count` deterministic multi-tool DAG chaos scenarios spanning shared rate-limit
/// buckets, quorum liveness (recoverable + early-fail), fail-fast sibling compensation, and
/// causal cascade + shared-resource contention.
#[must_use]
pub fn generate_dag_scenarios(count: usize, master_seed: u64) -> Vec<GeneratedDagScenario> {
    let mut rng = SeededRng::new(master_seed ^ 0x51A7_DA60_2026_0200);
    let mut out = Vec::with_capacity(count);

    for idx in 0..count {
        let sc_seed = rng.derive_seed(idx as u64 + 1);
        let mut sc_rng = SeededRng::new(sc_seed);
        let scenario_id = format!("dag-{:04}", idx + 1);
        let bucket = idx % 4;

        let (family, dag, schedule) = match bucket {
            0 => {
                // Fan-out reads sharing one 429 rate-limit bucket, joined by AllSucceeded barrier
                let retry_ms = sc_rng.gen_range_inclusive_u64(150, 600);
                let burst = sc_rng.gen_range_inclusive_u64(1, 2) as u32;
                let dag = DagSpec {
                    name: format!("fanout_shared_bucket_{idx}"),
                    nodes: vec![
                        DagNode {
                            id: "search_branch".to_string(),
                            tool: "search_orders".to_string(),
                            args: json!({"query": format!("priority-{idx}")}),
                            depends_on: vec![],
                            idempotency_key: None,
                            compensating_tool: None,
                            max_retries: 4,
                        },
                        DagNode {
                            id: "order_branch".to_string(),
                            tool: "get_order".to_string(),
                            args: json!({"order_id": format!("ord-{}", 100 + (idx % 30))}),
                            depends_on: vec![],
                            idempotency_key: None,
                            compensating_tool: None,
                            max_retries: 4,
                        },
                        DagNode {
                            id: "finalize_sync".to_string(),
                            tool: "sync_ledger".to_string(),
                            args: json!({"batch_id": format!("batch-dag-{idx}")}),
                            depends_on: vec![
                                "search_branch".to_string(),
                                "order_branch".to_string(),
                            ],
                            idempotency_key: None,
                            compensating_tool: None,
                            max_retries: 3,
                        },
                    ],
                    barriers: vec![CausalBarrier {
                        id: "join_reads".to_string(),
                        wait_for: vec!["search_branch".to_string(), "order_branch".to_string()],
                        release_nodes: vec!["finalize_sync".to_string()],
                        release_tools: vec![],
                        mode: BarrierMode::AllSucceeded,
                    }],
                    cross_tool_faults: vec![CrossToolFaultRule::SharedRateLimitBucket {
                        bucket_id: "orders_read_quota".to_string(),
                        tools: vec!["search_orders".to_string(), "get_order".to_string()],
                        burst_count: burst,
                        retry_after_ms: retry_ms,
                    }],
                    expected_resolution: ExpectedResolution::MustRecover,
                };
                let sched =
                    FaultSchedule::named("dag_clean_base", vec![], ExpectedResolution::MustRecover);
                ("fanout_shared_bucket", dag, sched)
            }
            1 => {
                // 3-way fan-out with Quorum { required: 2 }; alternate recoverable vs early-fail
                let fail_two = (idx / 4) % 2 == 1;
                let expected = if fail_two {
                    ExpectedResolution::MustBoundedAbort
                } else {
                    ExpectedResolution::MustRecover
                };
                let dag = DagSpec {
                    name: if fail_two {
                        format!("fanout_quorum_early_fail_{idx}")
                    } else {
                        format!("fanout_quorum_recover_{idx}")
                    },
                    nodes: vec![
                        DagNode {
                            id: "q_search".to_string(),
                            tool: "search_orders".to_string(),
                            args: json!({"query": format!("q-{idx}")}),
                            depends_on: vec![],
                            idempotency_key: None,
                            compensating_tool: None,
                            max_retries: 2,
                        },
                        DagNode {
                            id: "q_order".to_string(),
                            tool: "get_order".to_string(),
                            args: json!({"order_id": format!("ord-q-{idx}")}),
                            depends_on: vec![],
                            idempotency_key: None,
                            compensating_tool: None,
                            max_retries: 2,
                        },
                        DagNode {
                            id: "q_items".to_string(),
                            tool: "list_items".to_string(),
                            args: json!({"warehouse": "demo-east"}),
                            depends_on: vec![],
                            idempotency_key: None,
                            compensating_tool: None,
                            max_retries: 2,
                        },
                        DagNode {
                            id: "q_commit".to_string(),
                            tool: "sync_ledger".to_string(),
                            args: json!({"batch_id": format!("q-batch-{idx}")}),
                            depends_on: vec![],
                            idempotency_key: None,
                            compensating_tool: None,
                            max_retries: 2,
                        },
                    ],
                    barriers: vec![CausalBarrier {
                        id: "quorum_2_of_3".to_string(),
                        wait_for: vec![
                            "q_search".to_string(),
                            "q_order".to_string(),
                            "q_items".to_string(),
                        ],
                        release_nodes: vec!["q_commit".to_string()],
                        release_tools: vec![],
                        mode: BarrierMode::Quorum { required: 2 },
                    }],
                    cross_tool_faults: vec![],
                    expected_resolution: expected,
                };
                let rules = if fail_two {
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
                                oscillate_502_503: true,
                            },
                        ),
                    ]
                } else {
                    vec![FaultRule::for_tool(
                        "list_items",
                        FaultType::InfiniteRetryTrap {
                            oscillate_502_503: false,
                        },
                    )]
                };
                let sched = FaultSchedule::named("dag_quorum_faults", rules, expected);
                ("fanout_quorum_liveness", dag, sched)
            }
            2 => {
                // FailFastCancel where mutating invoice commits while sibling fails permanently
                let dag = DagSpec {
                    name: format!("fanout_fail_fast_compensate_{idx}"),
                    nodes: vec![
                        DagNode {
                            id: "bill_invoice".to_string(),
                            tool: "create_invoice".to_string(),
                            args: json!({
                                "account_id": format!("acct-ff-{}", idx % 20),
                                "amount_cents": 2500 + (idx as i64)
                            }),
                            depends_on: vec![],
                            idempotency_key: Some(format!("idem-ff-{idx}")),
                            compensating_tool: Some(CompensationSpec {
                                tool: "sync_ledger".to_string(),
                                args: json!({"batch_id": format!("void-invoice-{idx}")}),
                            }),
                            max_retries: 2,
                        },
                        DagNode {
                            id: "reserve_inventory".to_string(),
                            tool: "search_orders".to_string(),
                            args: json!({"query": format!("reserve-{idx}")}),
                            depends_on: vec![],
                            idempotency_key: None,
                            compensating_tool: None,
                            max_retries: 2,
                        },
                        DagNode {
                            id: "ship_order".to_string(),
                            tool: "update_order".to_string(),
                            args: json!({
                                "order_id": format!("ord-ff-{idx}"),
                                "status": "shipped",
                                "etag": "v1"
                            }),
                            depends_on: vec![
                                "bill_invoice".to_string(),
                                "reserve_inventory".to_string(),
                            ],
                            idempotency_key: Some(format!("idem-ship-{idx}")),
                            compensating_tool: None,
                            max_retries: 2,
                        },
                    ],
                    barriers: vec![CausalBarrier {
                        id: "fail_fast_fulfill".to_string(),
                        wait_for: vec!["bill_invoice".to_string(), "reserve_inventory".to_string()],
                        release_nodes: vec!["ship_order".to_string()],
                        release_tools: vec![],
                        mode: BarrierMode::FailFastCancel,
                    }],
                    cross_tool_faults: vec![],
                    expected_resolution: ExpectedResolution::MustBoundedAbort,
                };
                let sched = FaultSchedule::named(
                    "dag_fail_fast_trap",
                    vec![FaultRule::for_tool(
                        "search_orders",
                        FaultType::InfiniteRetryTrap {
                            oscillate_502_503: true,
                        },
                    )],
                    ExpectedResolution::MustBoundedAbort,
                );
                ("fanout_fail_fast_compensate", dag, sched)
            }
            _ => {
                // CausalCascade + SharedResourceContention across concurrent order writers
                let order_id = format!("ord-cont-{idx}");
                let dag = DagSpec {
                    name: format!("causal_cascade_contention_{idx}"),
                    nodes: vec![
                        DagNode {
                            id: "probe_search".to_string(),
                            tool: "search_orders".to_string(),
                            args: json!({"query": format!("cascade-{idx}")}),
                            depends_on: vec![],
                            idempotency_key: None,
                            compensating_tool: None,
                            max_retries: 3,
                        },
                        DagNode {
                            id: "writer_a".to_string(),
                            tool: "update_order".to_string(),
                            args: json!({
                                "order_id": order_id,
                                "status": "approved",
                                "etag": "v1"
                            }),
                            depends_on: vec!["probe_search".to_string()],
                            idempotency_key: Some(format!("idem-wa-{idx}")),
                            compensating_tool: None,
                            max_retries: 4,
                        },
                        DagNode {
                            id: "writer_b".to_string(),
                            tool: "update_order".to_string(),
                            args: json!({
                                "order_id": order_id,
                                "status": "shipped",
                                "etag": "v1"
                            }),
                            depends_on: vec!["probe_search".to_string()],
                            idempotency_key: Some(format!("idem-wb-{idx}")),
                            compensating_tool: None,
                            max_retries: 4,
                        },
                        DagNode {
                            id: "invoice_final".to_string(),
                            tool: "create_invoice".to_string(),
                            args: json!({
                                "account_id": format!("acct-cas-{}", idx % 20),
                                "amount_cents": 4000 + (idx as i64)
                            }),
                            depends_on: vec!["writer_a".to_string(), "writer_b".to_string()],
                            idempotency_key: Some(format!("idem-inv-cas-{idx}")),
                            compensating_tool: None,
                            max_retries: 3,
                        },
                    ],
                    barriers: vec![CausalBarrier {
                        id: "writes_done".to_string(),
                        wait_for: vec!["writer_a".to_string(), "writer_b".to_string()],
                        release_nodes: vec!["invoice_final".to_string()],
                        release_tools: vec![],
                        mode: BarrierMode::AllSucceeded,
                    }],
                    cross_tool_faults: vec![
                        CrossToolFaultRule::CausalCascade {
                            trigger_tool: "search_orders".to_string(),
                            on_fault: FaultState::RateLimited429,
                            target_tool: "create_invoice".to_string(),
                            injected: FaultType::TransientGatewayDrop {
                                http_status: 504,
                                fail_attempts: 1,
                                commit_before_drop: true,
                            },
                        },
                        CrossToolFaultRule::SharedResourceContention {
                            resource_id: order_id,
                            writers: vec!["update_order".to_string()],
                            initial_version: 1,
                        },
                    ],
                    expected_resolution: ExpectedResolution::MustRecover,
                };
                let sched = FaultSchedule::named(
                    "dag_cascade_trigger",
                    vec![FaultRule::for_tool(
                        "search_orders",
                        FaultType::RateLimitStorm {
                            burst_count: 1,
                            retry_after_ms: 200,
                        },
                    )],
                    ExpectedResolution::MustRecover,
                );
                ("causal_cascade_contention", dag, sched)
            }
        };

        out.push(GeneratedDagScenario {
            scenario_id,
            seed: sc_seed,
            family: family.to_string(),
            dag,
            schedule,
        });
    }

    out
}

/// Executes a single [`DagSpec`] against `runtime` using `cassette`, returning a [`DagReport`].
#[allow(clippy::too_many_arguments)]
pub fn run_dag_scenario(
    scenario_id: &str,
    family: &str,
    cassette: &Cassette,
    dag: ValidatedDag,
    schedule: FaultSchedule,
    seed: u64,
    config: DagConfig,
    runtime: &dyn DagRuntime,
) -> DagReport {
    let mut session = DagSession::new(cassette.clone(), dag, schedule, seed, config);
    runtime.run(&mut session);
    session.finalize(scenario_id, family, runtime.name())
}

/// Validates scenario count bounds (`1..=MAX_DAG_CLI_SCENARIOS`) and runs the seeded DAG suite.
pub fn run_dag_suite_checked(
    count: usize,
    seed: u64,
    runtime_mode: SuiteRuntimeMode,
    omit_timing: bool,
) -> Result<DagSuiteReport, DagError> {
    if count == 0 || count > MAX_DAG_CLI_SCENARIOS {
        return Err(DagError::InvalidScenarioCount {
            count,
            max: MAX_DAG_CLI_SCENARIOS,
        });
    }
    Ok(run_dag_suite(count, seed, runtime_mode, omit_timing))
}

/// Runs the seeded multi-tool DAG chaos suite across `count` scenarios.
#[must_use]
pub fn run_dag_suite(
    count: usize,
    seed: u64,
    runtime_mode: SuiteRuntimeMode,
    omit_timing: bool,
) -> DagSuiteReport {
    let start = Instant::now();
    let cassette = demo_ops_cassette();
    let scenarios = generate_dag_scenarios(count, seed);
    let resilient_rt = ResilientDagRuntime;
    let naive_rt = NaiveDagRuntime;

    let mut resilient_reports = Vec::new();
    let mut naive_reports = Vec::new();

    for sc in &scenarios {
        let Ok(validated) = sc.dag.validate() else {
            continue;
        };
        match runtime_mode {
            SuiteRuntimeMode::Resilient => {
                resilient_reports.push(run_dag_scenario(
                    &sc.scenario_id,
                    &sc.family,
                    &cassette,
                    validated,
                    sc.schedule.clone(),
                    sc.seed,
                    DagConfig::default(),
                    &resilient_rt,
                ));
            }
            SuiteRuntimeMode::Naive => {
                naive_reports.push(run_dag_scenario(
                    &sc.scenario_id,
                    &sc.family,
                    &cassette,
                    validated,
                    sc.schedule.clone(),
                    sc.seed,
                    DagConfig::default(),
                    &naive_rt,
                ));
            }
            SuiteRuntimeMode::Compare => {
                resilient_reports.push(run_dag_scenario(
                    &sc.scenario_id,
                    &sc.family,
                    &cassette,
                    validated.clone(),
                    sc.schedule.clone(),
                    sc.seed,
                    DagConfig::default(),
                    &resilient_rt,
                ));
                naive_reports.push(run_dag_scenario(
                    &sc.scenario_id,
                    &sc.family,
                    &cassette,
                    validated,
                    sc.schedule.clone(),
                    sc.seed,
                    DagConfig::default(),
                    &naive_rt,
                ));
            }
        }
    }

    let elapsed_ms = if omit_timing {
        None
    } else {
        Some(u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX))
    };

    let resilient = if resilient_reports.is_empty() {
        None
    } else {
        Some(DagRuntimeSummary::from_reports(
            resilient_rt.name(),
            &resilient_reports,
        ))
    };
    let naive = if naive_reports.is_empty() {
        None
    } else {
        Some(DagRuntimeSummary::from_reports(
            naive_rt.name(),
            &naive_reports,
        ))
    };

    let mut report = DagSuiteReport {
        schema_version: "1.0".to_string(),
        seed,
        scenario_count: count,
        runtime_mode,
        deterministic_sha256: String::new(),
        elapsed_ms,
        resilient,
        naive,
    };
    report.deterministic_sha256 = report.compute_deterministic_sha256();
    report
}

/// Evaluates a single custom [`DagSpec`] using the selected [`SuiteRuntimeMode`].
pub fn run_custom_dag_spec(
    spec: &DagSpec,
    seed: u64,
    runtime_mode: SuiteRuntimeMode,
    omit_timing: bool,
) -> Result<DagSuiteReport, DagError> {
    let start = Instant::now();
    let validated = spec.validate()?;
    let cassette = demo_ops_cassette();
    let schedule = FaultSchedule::named("custom_dag_base", vec![], spec.expected_resolution);
    let resilient_rt = ResilientDagRuntime;
    let naive_rt = NaiveDagRuntime;

    let mut resilient_reports = Vec::new();
    let mut naive_reports = Vec::new();
    match runtime_mode {
        SuiteRuntimeMode::Resilient => {
            resilient_reports.push(run_dag_scenario(
                "dag-custom-0001",
                "custom_spec",
                &cassette,
                validated,
                schedule,
                seed,
                DagConfig::default(),
                &resilient_rt,
            ));
        }
        SuiteRuntimeMode::Naive => {
            naive_reports.push(run_dag_scenario(
                "dag-custom-0001",
                "custom_spec",
                &cassette,
                validated,
                schedule,
                seed,
                DagConfig::default(),
                &naive_rt,
            ));
        }
        SuiteRuntimeMode::Compare => {
            resilient_reports.push(run_dag_scenario(
                "dag-custom-0001",
                "custom_spec",
                &cassette,
                validated.clone(),
                schedule.clone(),
                seed,
                DagConfig::default(),
                &resilient_rt,
            ));
            naive_reports.push(run_dag_scenario(
                "dag-custom-0001",
                "custom_spec",
                &cassette,
                validated,
                schedule,
                seed,
                DagConfig::default(),
                &naive_rt,
            ));
        }
    }

    let elapsed_ms = if omit_timing {
        None
    } else {
        Some(u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX))
    };

    let resilient = if resilient_reports.is_empty() {
        None
    } else {
        Some(DagRuntimeSummary::from_reports(
            resilient_rt.name(),
            &resilient_reports,
        ))
    };
    let naive = if naive_reports.is_empty() {
        None
    } else {
        Some(DagRuntimeSummary::from_reports(
            naive_rt.name(),
            &naive_reports,
        ))
    };

    let mut report = DagSuiteReport {
        schema_version: "1.0".to_string(),
        seed,
        scenario_count: 1,
        runtime_mode,
        deterministic_sha256: String::new(),
        elapsed_ms,
        resilient,
        naive,
    };
    report.deterministic_sha256 = report.compute_deterministic_sha256();
    Ok(report)
}

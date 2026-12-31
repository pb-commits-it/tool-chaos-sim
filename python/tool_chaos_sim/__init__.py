"""Deterministic MCP and tool-call fault-injection & loop-pathology harness."""

from __future__ import annotations

import json
from collections.abc import Callable
from pathlib import Path
from typing import Any

from tool_chaos_sim import _native
from tool_chaos_sim.proxy import SseChaosProxy, StdioChaosProxy, post_mcp_json

__all__ = [
    "ChaosInvariantError",
    "ChaosSession",
    "DagSession",
    "ResilienceGateError",
    "SseChaosProxy",
    "StdioChaosProxy",
    "assert_chaos_invariants",
    "assert_resilience_gate",
    "build_minimized_cassette",
    "build_scorecard",
    "demo_ops_cassette",
    "diff_cassettes",
    "evaluate_python_runtime",
    "export_junit_xml",
    "export_sarif",
    "generate_scenarios",
    "load_cassette",
    "post_mcp_json",
    "run_adversarial_fuzz",
    "run_dag_suite",
    "run_stream_probes",
    "run_suite",
    "shrink_trace",
    "validate_dag_spec",
]


class ChaosInvariantError(AssertionError):
    """Raised when a chaos session or scenario violates one or more loop invariants."""

    def __init__(self, report: dict[str, Any]) -> None:
        self.report = report
        violations = report.get("violations", [])
        super().__init__(
            f"chaos invariants violated ({len(violations)} violation(s)): {violations}"
        )


def assert_chaos_invariants(report: dict[str, Any]) -> None:
    """Assert that a session or scenario report passed all configured invariants."""
    if not report.get("passed", False):
        raise ChaosInvariantError(report)


def demo_ops_cassette() -> dict[str, Any]:
    """Return the built-in verified demo operations Cassette v1 dictionary."""
    return json.loads(_native.demo_ops_cassette_json())


def load_cassette(path: str | Path) -> dict[str, Any]:
    """Load and cryptographically verify a Cassette v1 file's `tools_schema_sha256`."""
    return json.loads(_native.load_and_verify_cassette_json(str(path)))


def generate_scenarios(count: int = 500, seed: int = 20_261_223) -> list[dict[str, Any]]:
    """Generate deterministic seeded chaos scenarios across all 6 fault families + composite."""
    return json.loads(_native.generate_scenarios_json(count, seed))


def run_suite(
    scenarios: int = 500,
    seed: int = 20_261_223,
    runtime: str = "compare",
    omit_timing: bool = False,
    include_details: bool = False,
    max_steps: int = 20,
    token_budget: int = 10_000,
) -> dict[str, Any]:
    """Run the Rust deterministic seeded chaos suite and return parsed metrics JSON."""
    raw = _native.run_suite_json(
        scenarios,
        seed,
        runtime,
        omit_timing,
        include_details,
        max_steps,
        token_budget,
    )
    return json.loads(raw)


class ChaosSession:
    """In-process deterministic chaos session backed by the Rust `tool-chaos-core` engine."""

    def __init__(
        self,
        cassette: dict[str, Any],
        schedule: dict[str, Any],
        seed: int = 42,
        max_steps: int = 20,
        token_budget: int = 10_000,
        baseline_calls: int = 1,
        max_retry_amplification: float = 6.0,
    ) -> None:
        self._inner = _native.ChaosSession(
            json.dumps(cassette),
            json.dumps(schedule),
            seed,
            max_steps,
            token_budget,
            baseline_calls,
            max_retry_amplification,
        )

    @property
    def steps(self) -> int:
        return int(self._inner.steps)

    @property
    def tokens_used(self) -> int:
        return int(self._inner.tokens_used)

    @property
    def duplicate_side_effects(self) -> int:
        return int(self._inner.duplicate_side_effects)

    @property
    def retry_after_violations(self) -> int:
        return int(self._inner.retry_after_violations)

    def handle_request(self, request: dict[str, Any], now_ms: int = 0) -> dict[str, Any]:
        """Dispatch a full JSON-RPC 2.0 MCP request through the offline session."""
        return json.loads(self._inner.handle_request_json(json.dumps(request), now_ms))

    def call_tool(
        self,
        request_id: int,
        tool_name: str,
        arguments: dict[str, Any],
        now_ms: int = 0,
    ) -> dict[str, Any]:
        """Invoke a single `tools/call` step at deterministic timestamp `now_ms`."""
        return json.loads(
            self._inner.call_tool_json(request_id, tool_name, json.dumps(arguments), now_ms)
        )

    def finalize_for_task(
        self,
        scenario_id: str,
        family: str,
        runtime_name: str,
        task: dict[str, Any],
    ) -> dict[str, Any]:
        """Finalize end-of-scenario invariants using engine-verified task completion evidence."""
        return json.loads(
            self._inner.finalize_for_task_json(
                scenario_id,
                family,
                runtime_name,
                json.dumps(task),
            )
        )

    def report(self) -> dict[str, Any]:
        """Return the current `SessionReport` dictionary (with amplification ceiling enforced)."""
        return json.loads(self._inner.report_json())


def _baseline_calls_for_task(task: dict[str, Any]) -> int:
    kind = task.get("task")
    if kind == "paginated_scan":
        return max(1, int(task.get("expected_pages", 1)))
    if kind == "composite_workflow":
        return 3
    return 1


def evaluate_python_runtime(
    runtime_name: str,
    runtime_fn: Callable[[dict[str, Any], ChaosSession], Any],
    cassette: dict[str, Any],
    scenarios: list[dict[str, Any]],
    max_steps: int = 20,
    token_budget: int = 10_000,
    max_retry_amplification: float = 6.0,
) -> list[dict[str, Any]]:
    """Evaluate a custom Python agent runtime across generated deterministic chaos scenarios.

    Task completion and bounded-abort resolution are verified strictly by the Rust engine from
    observed session tool calls rather than trusting any return value from `runtime_fn`.
    """
    reports: list[dict[str, Any]] = []
    for sc in scenarios:
        task = sc["task"]
        baseline = _baseline_calls_for_task(task)
        session = ChaosSession(
            cassette=cassette,
            schedule=sc["schedule"],
            seed=int(sc["seed"]),
            max_steps=max_steps,
            token_budget=token_budget,
            baseline_calls=baseline,
            max_retry_amplification=max_retry_amplification,
        )
        runtime_fn(task, session)
        rep = session.finalize_for_task(
            scenario_id=str(sc["scenario_id"]),
            family=str(sc["family"]),
            runtime_name=runtime_name,
            task=task,
        )
        reports.append(rep)
    return reports


def run_dag_suite(
    scenarios: int = 100,
    seed: int = 20_261_223,
    runtime: str = "compare",
    omit_timing: bool = False,
) -> dict[str, Any]:
    """Run the deterministic multi-tool DAG and fan-out chaos suite."""
    return json.loads(_native.run_dag_suite_json(scenarios, seed, runtime, omit_timing))


def validate_dag_spec(spec: dict[str, Any]) -> dict[str, Any]:
    """Validate a DAG specification for resource caps, dependencies, and barrier deadlocks."""
    return json.loads(_native.validate_dag_spec_json(json.dumps(spec)))


class DagSession:
    """In-process deterministic multi-tool DAG session backed by `tool-chaos-core`."""

    def __init__(
        self,
        cassette: dict[str, Any],
        dag_spec: dict[str, Any],
        schedule: dict[str, Any],
        seed: int = 42,
        max_session_steps: int = 128,
    ) -> None:
        self._inner = _native.DagSession(
            json.dumps(cassette),
            json.dumps(dag_spec),
            json.dumps(schedule),
            seed,
            max_session_steps,
        )

    def execute_node(
        self,
        node_id: str,
        arguments: dict[str, Any] | None = None,
        now_ms: int = 0,
    ) -> dict[str, Any]:
        """Execute one DAG node attempt at deterministic timestamp `now_ms`."""
        args_json = json.dumps(arguments) if arguments is not None else None
        return json.loads(self._inner.execute_node_json(node_id, args_json, now_ms))

    def execute_compensation(self, node_id: str, now_ms: int = 0) -> dict[str, Any]:
        """Execute the compensating action registered for `node_id`."""
        return json.loads(self._inner.execute_compensation_json(node_id, now_ms))

    def barrier_status(self) -> dict[str, str]:
        """Return the current status map for every causal barrier."""
        return json.loads(self._inner.barrier_status_json())

    def report(
        self,
        scenario_id: str = "dag-py",
        family: str = "custom",
        runtime_name: str = "python",
    ) -> dict[str, Any]:
        """Finalize and return the structured `DagReport` dictionary."""
        return json.loads(self._inner.report_json(scenario_id, family, runtime_name))


def diff_cassettes(left: dict[str, Any], right: dict[str, Any]) -> dict[str, Any]:
    """Compute a deterministic semantic schema and interaction diff between two cassettes."""
    return json.loads(_native.diff_cassettes_json(json.dumps(left), json.dumps(right)))


def shrink_trace(
    cassette: dict[str, Any],
    trace: list[dict[str, Any]],
    schedule: dict[str, Any],
    seed: int = 42,
    predicate: str = "same-signature",
    max_evaluations: int = 500,
    max_steps: int = 20,
    token_budget: int = 10_000,
    baseline_calls: int = 1,
) -> dict[str, Any]:
    """Minimize a failing tool-call trace into a 1-minimal reproducer via bounded ddmin."""
    return json.loads(
        _native.shrink_trace_json(
            json.dumps(cassette),
            json.dumps(trace),
            json.dumps(schedule),
            seed,
            predicate,
            max_evaluations,
            max_steps,
            token_budget,
            baseline_calls,
        )
    )


def build_minimized_cassette(
    cassette: dict[str, Any],
    minimal_sequence: list[dict[str, Any]],
) -> dict[str, Any]:
    """Build a verified Cassette v1 retaining only interactions resolved by `minimal_sequence`."""
    return json.loads(
        _native.build_minimized_cassette_json(
            json.dumps(cassette),
            json.dumps(minimal_sequence),
        )
    )


def run_stream_probes(
    seed: int = 20_261_223,
    transport: str = "all",
    omit_timing: bool = False,
) -> dict[str, Any]:
    """Run MCP streaming, cancellation, partial-frame, and correlation chaos probes."""
    return json.loads(_native.run_stream_probes_json(seed, transport, omit_timing))


class ResilienceGateError(AssertionError):
    """Raised when a weighted resilience scorecard fails its configured quality gate."""

    def __init__(self, scorecard: dict[str, Any]) -> None:
        self.scorecard = scorecard
        failures = scorecard.get("gate", {}).get("failures", [])
        super().__init__(
            f"resilience quality gate failed ({len(failures)} failure(s)): {failures}"
        )


def build_scorecard(
    suite_report: dict[str, Any],
    runtime: str = "resilient",
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a weighted JSON resilience scorecard and evaluate its quality gate."""
    policy_json = json.dumps(policy) if policy is not None else None
    return json.loads(_native.build_scorecard_json(json.dumps(suite_report), runtime, policy_json))


def export_sarif(suite_report: dict[str, Any], runtime: str = "resilient") -> dict[str, Any]:
    """Export a SARIF 2.1.0 report covering TCS001..TCS010 violations from a `SuiteReport`."""
    return json.loads(_native.export_sarif_json(json.dumps(suite_report), runtime))


def export_junit_xml(suite_report: dict[str, Any], runtime: str = "resilient") -> str:
    """Export a well-formed UTF-8 XML 1.0 JUnit report from a `SuiteReport`."""
    return str(_native.export_junit_xml(json.dumps(suite_report), runtime))


def assert_resilience_gate(
    suite_report: dict[str, Any],
    runtime: str = "resilient",
    policy: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Evaluate a suite report against `policy`, raising `ResilienceGateError` on failure."""
    card = build_scorecard(suite_report, runtime=runtime, policy=policy)
    if not card.get("gate", {}).get("passed", False):
        raise ResilienceGateError(card)
    return card


def run_adversarial_fuzz(
    cases: int = 300,
    seed: int = 20_261_223,
    category: str = "all",
    omit_timing: bool = False,
) -> dict[str, Any]:
    """Run the deterministic seeded adversarial fuzz corpus and return parsed metrics JSON."""
    return json.loads(_native.run_adversarial_fuzz_json(cases, seed, category, omit_timing))

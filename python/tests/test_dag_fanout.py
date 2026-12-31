from __future__ import annotations

import json
from pathlib import Path

import pytest
import tool_chaos_sim as tcs

REPO_ROOT = Path(__file__).resolve().parents[2]


def test_python_dag_suite_is_deterministic_and_separates_runtimes() -> None:
    rep1 = tcs.run_dag_suite(scenarios=40, seed=20261223, runtime="compare", omit_timing=True)
    rep2 = tcs.run_dag_suite(scenarios=40, seed=20261223, runtime="compare", omit_timing=True)
    assert rep1 == rep2
    assert rep1["deterministic_sha256"] == rep2["deterministic_sha256"]
    assert rep1["resilient"]["passed_scenarios"] == 40
    assert rep1["resilient"]["barrier_violations"] == 0
    assert rep1["resilient"]["orphan_side_effects"] == 0
    assert rep1["resilient"]["shared_bucket_violations"] == 0
    assert rep1["naive"]["failed_scenarios"] >= 30


def test_python_dag_validation_and_session_lifecycle() -> None:
    fixture = REPO_ROOT / "fixtures" / "schedules" / "dag_fanout_barrier.json"
    spec = json.loads(fixture.read_text("utf-8"))
    validated = tcs.validate_dag_spec(spec)
    assert len(validated["topo_order"]) == 6
    assert len(validated["resolved_barriers"]) == 2

    bad_cycle = {
        "name": "bad_cycle",
        "nodes": [
            {"id": "a", "tool": "search_orders", "args": {"query": "a"}, "depends_on": ["b"]},
            {"id": "b", "tool": "get_order", "args": {"order_id": "b"}, "depends_on": ["a"]},
        ],
    }
    with pytest.raises(ValueError, match="cycle"):
        tcs.validate_dag_spec(bad_cycle)

    cassette = tcs.demo_ops_cassette()
    clean_schedule = {
        "name": "clean",
        "expected_resolution": "must_recover",
        "rules": [],
    }
    sess = tcs.DagSession(cassette=cassette, dag_spec=spec, schedule=clean_schedule, seed=42)
    status_before = sess.barrier_status()
    assert status_before["reads_quorum"] == "waiting"

    # Calling a gated node early triggers CausalBarrierViolation
    sess.execute_node("approve_order", now_ms=0)
    rep = sess.report()
    assert not rep["passed"]
    assert rep["barrier_violations"] >= 1

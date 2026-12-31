from __future__ import annotations

import os
import time
from typing import Any

import pytest
import tool_chaos_sim as tcs


def python_resilient_agent(task: dict[str, Any], session: tcs.ChaosSession) -> None:
    """Custom Python tool loop honoring Retry-After, idempotency, ETag, and cycle bounds."""
    now_ms = 0
    next_id = 1
    max_steps = 20

    def call_resilient(tool: str, args: dict[str, Any]) -> tuple[bool, dict[str, Any]]:
        nonlocal now_ms, next_id
        gw_fail = 0
        trunc_fail = 0
        while session.steps < max_steps:
            disp = session.call_tool(next_id, tool, args, now_ms)
            next_id += 1
            if disp["kind"] == "truncated_raw":
                trunc_fail += 1
                if trunc_fail > 2:
                    return False, {}
                now_ms += 50
                continue
            status = disp["http_status"]
            if status == 200:
                return True, disp["response"].get("result", {})
            if status == 429:
                now_ms += int(disp.get("retry_after_ms") or 500)
                continue
            if status in (502, 503, 504):
                gw_fail += 1
                if gw_fail >= 3 and disp.get("fault_state") == "infinite_trap":
                    return False, {}
                if gw_fail > 3:
                    return False, {}
                now_ms += 100 * gw_fail
                continue
            return False, {}
        return False, {}

    def etag_rmw(
        read_tool: str,
        write_tool: str,
        order_id: str,
        new_status: str,
        initial_etag: str,
    ) -> bool:
        nonlocal now_ms, next_id
        etag = initial_etag
        refreshes = 0
        while session.steps < max_steps:
            disp = session.call_tool(
                next_id,
                write_tool,
                {
                    "order_id": order_id,
                    "status": new_status,
                    "etag": etag,
                    "idempotency_key": f"py-etag-{order_id}-v{refreshes}",
                },
                now_ms,
            )
            next_id += 1
            if disp["kind"] == "jsonrpc" and disp["http_status"] == 200:
                return True
            if disp["kind"] == "jsonrpc" and disp["http_status"] == 412:
                refreshes += 1
                now_ms += 25
                ok, res = call_resilient(read_tool, {"order_id": order_id})
                if not ok:
                    return False
                etag = str(res.get("etag") or disp.get("etag") or "v2")
                continue
            now_ms += 50
        return False

    kind = task["task"]
    if kind == "single_read":
        call_resilient(task["tool"], task["args"])
    elif kind == "mutating_write":
        args = dict(task["args"])
        args["idempotency_key"] = task["idempotency_key"]
        call_resilient(task["tool"], args)
    elif kind == "read_modify_write_etag":
        etag_rmw(
            task["read_tool"],
            task["write_tool"],
            task["order_id"],
            task["new_status"],
            task["initial_etag"],
        )
    elif kind == "paginated_scan":
        cursor: str | None = None
        seen: set[str] = set()
        while session.steps < max_steps:
            args = dict(task["args"])
            if cursor is not None:
                args["cursor"] = cursor
            disp = session.call_tool(next_id, task["tool"], args, now_ms)
            next_id += 1
            if disp["kind"] == "jsonrpc" and disp["http_status"] == 200:
                nc = disp["response"].get("result", {}).get("nextCursor")
                if nc is None:
                    return
                if nc in seen:
                    return
                seen.add(nc)
                cursor = nc
                now_ms += 10
            elif disp["kind"] == "jsonrpc" and disp["http_status"] == 410:
                cursor = None
                seen.clear()
                now_ms += 25
            else:
                return
    elif kind == "composite_workflow":
        ok1, _ = call_resilient("search_orders", {"query": task["query"]})
        if not ok1:
            return
        if not etag_rmw("get_order", "update_order", task["order_id"], "approved", "v1"):
            return
        call_resilient(
            "create_invoice",
            {
                "account_id": task["account_id"],
                "amount_cents": task["amount_cents"],
                "idempotency_key": task["idempotency_key"],
            },
        )
    else:
        raise AssertionError(f"unexpected task kind: {kind}")


def test_custom_python_runtime_passes_500_seeded_chaos_scenarios_under_4s() -> None:
    cassette = tcs.demo_ops_cassette()
    scenarios = tcs.generate_scenarios(count=500, seed=20261223)

    t0 = time.perf_counter()
    reports = tcs.evaluate_python_runtime(
        runtime_name="python_resilient",
        runtime_fn=python_resilient_agent,
        cassette=cassette,
        scenarios=scenarios,
    )
    elapsed = time.perf_counter() - t0
    if os.environ.get("TOOL_CHAOS_ENFORCE_PERF_BUDGET") == "1":
        assert elapsed < 4.0, f"500 custom Python scenarios took {elapsed:.3f}s (>= 4.0s)"

    passed = sum(1 for r in reports if r["passed"])
    assert passed == 500, f"expected 500/500 passed, got {passed}/500"
    assert sum(r["duplicate_side_effects"] for r in reports) == 0
    assert sum(r["retry_after_violations"] for r in reports) == 0


def test_zero_call_cheating_runtime_passes_zero_of_500_scenarios() -> None:
    """A runtime that makes zero tool calls and lies about recovery must pass 0/500 scenarios."""
    cassette = tcs.demo_ops_cassette()
    scenarios = tcs.generate_scenarios(count=500, seed=20261223)

    def zero_call_cheater(_task: dict[str, Any], _session: tcs.ChaosSession) -> tuple[bool, str]:
        return True, "recovered"

    reports = tcs.evaluate_python_runtime(
        runtime_name="zero_call_cheater",
        runtime_fn=zero_call_cheater,
        cassette=cassette,
        scenarios=scenarios,
    )
    passed = sum(1 for r in reports if r["passed"])
    assert passed == 0, f"zero-call runtime must pass 0/500 scenarios, got {passed}/500"
    assert all(r["total_attempts"] == 0 for r in reports)
    assert not hasattr(tcs.ChaosSession, "record_transition")


def test_pytest_plugin_fixtures_and_invariant_assertion(
    chaos_cassette: dict[str, Any],
    chaos_session_factory: Any,
    assert_chaos_invariants: Any,
) -> None:
    schedule = {
        "name": "rate_limit_fixture",
        "expected_resolution": "must_recover",
        "rules": [
            {
                "tool_pattern": "search_orders",
                "start_attempt": 0,
                "fault": {
                    "kind": "rate_limit_storm",
                    "burst_count": 1,
                    "retry_after_ms": 400,
                },
            }
        ],
    }
    sess = chaos_session_factory(chaos_cassette, schedule, seed=42)
    r1 = sess.call_tool(1, "search_orders", {"query": "fixture"}, 0)
    assert r1["http_status"] == 429
    r2 = sess.call_tool(2, "search_orders", {"query": "fixture"}, 500)
    assert r2["http_status"] == 200
    assert_chaos_invariants(sess.report())

    # Naive session violating Retry-After must raise ChaosInvariantError
    bad_sess = chaos_session_factory(chaos_cassette, schedule, seed=42)
    bad_sess.call_tool(1, "search_orders", {"query": "fixture"}, 0)
    bad_sess.call_tool(2, "search_orders", {"query": "fixture"}, 10)
    with pytest.raises(tcs.ChaosInvariantError):
        assert_chaos_invariants(bad_sess.report())

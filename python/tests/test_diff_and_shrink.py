from __future__ import annotations

import copy
import json
from pathlib import Path

import pytest
import tool_chaos_sim as tcs


def test_python_diff_cassettes_and_shrink_trace(tmp_path: Path) -> None:
    cassette = tcs.demo_ops_cassette()
    same = tcs.diff_cassettes(cassette, cassette)
    assert same["schema_changed"] is False
    assert same["breaking_change_count"] == 0

    schedule = {
        "name": "post_exec_504",
        "expected_resolution": "must_recover",
        "rules": [
            {
                "tool_pattern": "create_invoice",
                "start_attempt": 0,
                "fault": {
                    "kind": "transient_gateway_drop",
                    "http_status": 504,
                    "fail_attempts": 1,
                    "commit_before_drop": True,
                },
            }
        ],
    }

    trace = [
        {"id": i + 1, "tool": "search_orders", "args": {"query": f"n-{i}"}, "now_ms": i * 25}
        for i in range(10)
    ]
    trace.append(
        {
            "id": "inv-1",
            "tool": "create_invoice",
            "args": {"account_id": "acct-py", "amount_cents": 3200, "idempotency_key": "k-1"},
            "now_ms": 500,
        }
    )
    trace.extend(
        {"id": 100 + i, "tool": "get_order", "args": {"order_id": f"ord-{i}"}, "now_ms": 600 + i}
        for i in range(8)
    )
    trace.append(
        {
            "id": "inv-2",
            "tool": "create_invoice",
            "args": {"account_id": "acct-py", "amount_cents": 3200, "idempotency_key": "k-2"},
            "now_ms": 900,
        }
    )

    res = tcs.shrink_trace(
        cassette=cassette,
        trace=trace,
        schedule=schedule,
        seed=42,
        predicate="duplicate_side_effect",
        max_evaluations=400,
        max_steps=40,
    )
    assert res["original_len"] == 20
    assert res["minimized_len"] == 2
    assert res["is_1_minimal"] is True
    assert res["budget_exhausted"] is False
    assert [c["id"] for c in res["minimal_sequence"]] == ["inv-1", "inv-2"]

    min_cas = tcs.build_minimized_cassette(cassette, res["minimal_sequence"])
    assert min_cas["tools_schema_sha256"] == cassette["tools_schema_sha256"]
    assert len(min_cas["interactions"]) == 1
    min_path = tmp_path / "min_cassette.json"
    min_path.write_text(json.dumps(min_cas), encoding="utf-8")
    loaded = tcs.load_cassette(min_path)
    assert loaded["tools_schema_sha256"] == cassette["tools_schema_sha256"]

    # Clean trace must raise ValueError (OriginalDidNotFail)
    clean_schedule = {"name": "clean", "expected_resolution": "must_recover", "rules": []}
    with pytest.raises(ValueError, match="did not satisfy"):
        tcs.shrink_trace(cassette=copy.deepcopy(cassette), trace=trace[:3], schedule=clean_schedule)

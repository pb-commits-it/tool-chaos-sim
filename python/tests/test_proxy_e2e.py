from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import tool_chaos_sim as tcs
from tool_chaos_sim.proxy import SseChaosProxy, StdioChaosProxy, post_mcp_json


def test_self_contained_wheel_sse_proxy_e2e(chaos_cassette: dict[str, Any]) -> None:
    schedule = {
        "name": "py_sse_e2e",
        "expected_resolution": "must_recover",
        "rules": [
            {
                "tool_pattern": "search_orders",
                "start_attempt": 0,
                "fault": {
                    "kind": "rate_limit_storm",
                    "burst_count": 1,
                    "retry_after_ms": 500,
                },
            },
            {
                "tool_pattern": "create_invoice",
                "start_attempt": 0,
                "fault": {
                    "kind": "transient_gateway_drop",
                    "http_status": 504,
                    "fail_attempts": 1,
                    "commit_before_drop": True,
                },
            },
        ],
    }

    with SseChaosProxy(cassette=chaos_cassette, schedule=schedule, seed=42, baseline_calls=2) as px:
        st1, hdr1, _ = post_mcp_json(
            px.mcp_url,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "search_orders", "arguments": {"query": "py"}},
            },
            headers={"X-Chaos-Virtual-Time-Ms": "0"},
        )
        assert st1 == 429
        assert "retry-after" in {k.lower() for k in hdr1}

        st2, _, body2 = post_mcp_json(
            px.mcp_url,
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {"name": "search_orders", "arguments": {"query": "py"}},
            },
            headers={"X-Chaos-Virtual-Time-Ms": "600"},
        )
        assert st2 == 200
        assert "result" in body2

        # 504 post-exec drop followed by safe idempotent replay
        inv_req = {
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": {
                "name": "create_invoice",
                "arguments": {
                    "account_id": "acct-py-1",
                    "amount_cents": 1500,
                    "idempotency_key": "py-idem-1",
                },
            },
        }
        st3, _, _ = post_mcp_json(px.mcp_url, inv_req, headers={"X-Chaos-Virtual-Time-Ms": "700"})
        assert st3 == 504
        inv_req["id"] = 4
        st4, _, body4 = post_mcp_json(
            px.mcp_url, inv_req, headers={"X-Chaos-Virtual-Time-Ms": "800"}
        )
        assert st4 == 200
        assert body4["result"]["idempotent_replay"] is True

    assert px.report is not None
    assert px.report["passed"] is True
    assert px.report["duplicate_side_effects"] == 0
    assert px.report["retry_after_violations"] == 0


def test_self_contained_wheel_stdio_record_and_offline_replay(tmp_path: Path) -> None:
    cassette_path = tmp_path / "py_recorded.json"
    mock_server = (
        "import json, sys\n"
        "for line in sys.stdin:\n"
        "    line = line.strip()\n"
        "    if not line:\n"
        "        continue\n"
        "    req = json.loads(line)\n"
        "    if 'id' not in req:\n"
        "        continue\n"
        "    m, rid = req['method'], req['id']\n"
        "    if m == 'initialize':\n"
        "        res = {'protocolVersion':'2024-11-05',"
        "'serverInfo':{'name':'py-mock','version':'1.0'}}\n"
        "    elif m == 'tools/list':\n"
        "        schema = {'type':'object','required':['order_id'],"
        "'properties':{'order_id':{'type':'string'}}}\n"
        "        res = {'tools':[{'name':'get_order','description':'Fetch',"
        "'inputSchema':schema}]}\n"
        "    else:\n"
        "        res = {'order_id': req['params']['arguments']['order_id'], 'etag': 'v1'}\n"
        "    sys.stdout.write(json.dumps({'jsonrpc':'2.0','id':rid,'result':res}) + '\\n')\n"
        "    sys.stdout.flush()\n"
    )
    record_lines = [
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}}),
        json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"}),
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {"name": "get_order", "arguments": {"order_id": "ord-py-9"}},
            }
        ),
    ]
    responses, recorded = StdioChaosProxy.record_batch(
        lines=record_lines,
        upstream_cmd=[sys.executable, "-u", "-c", mock_server],
        cassette_out=cassette_path,
    )
    assert len(responses) == 3
    assert recorded["tools"][0]["name"] == "get_order"

    reloaded = tcs.load_cassette(cassette_path)
    schedule = {
        "name": "trunc_replay",
        "expected_resolution": "must_recover",
        "rules": [
            {
                "tool_pattern": "get_order",
                "start_attempt": 0,
                "fault": {
                    "kind": "truncated_json_args",
                    "cut": "mid_object",
                    "fail_attempts": 1,
                    "permanent": False,
                },
            }
        ],
    }
    replay_lines = [
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 10,
                "method": "tools/call",
                "params": {"name": "get_order", "arguments": {"order_id": "ord-py-9"}},
            }
        ),
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {"name": "get_order", "arguments": {"order_id": "ord-py-9"}},
            }
        ),
    ]
    out_lines, rep = StdioChaosProxy.replay_batch(
        lines=replay_lines,
        cassette=reloaded,
        schedule=schedule,
        seed=42,
        enforce_invariants=True,
    )
    assert len(out_lines) == 2
    assert rep["passed"] is True
    # First output line is truncated invalid JSON, second recovers cleanly
    try:
        json.loads(out_lines[0])
        raise AssertionError("expected truncated invalid JSON on attempt 1")
    except json.JSONDecodeError:
        pass
    ok_resp = json.loads(out_lines[1])
    assert ok_resp["result"]["order_id"] == "ord-py-9"

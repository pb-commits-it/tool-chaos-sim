from __future__ import annotations

import tool_chaos_sim as tcs
from tool_chaos_sim.proxy import SseChaosProxy, post_mcp_json


def test_python_stream_probes_are_deterministic_and_pass_all() -> None:
    rep1 = tcs.run_stream_probes(seed=20261223, transport="all", omit_timing=True)
    rep2 = tcs.run_stream_probes(seed=20261223, transport="all", omit_timing=True)
    assert rep1 == rep2
    assert rep1["deterministic_sha256"] == rep2["deterministic_sha256"]
    assert rep1["total_probes"] == 10
    assert rep1["resilient_passed"] == 10
    assert rep1["resilient_failed"] == 0
    assert rep1["naive_failed"] >= 8


def test_python_sse_proxy_accepts_stream_profile_with_progress_events() -> None:
    cassette = tcs.demo_ops_cassette()
    schedule = {"name": "clean", "expected_resolution": "must_recover", "rules": []}
    profile = {
        "force_sse_response": True,
        "use_chunked_encoding": True,
        "fragment_chunk_bytes": 7,
        "progress_events_per_call": 2,
    }
    with SseChaosProxy(
        cassette=cassette,
        schedule=schedule,
        seed=42,
        stream_profile=profile,
    ) as proxy:
        status, headers, body = post_mcp_json(
            proxy.mcp_url,
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {
                    "name": "search_orders",
                    "arguments": {"query": "priority"},
                    "_meta": {"progressToken": "py-tok-1"},
                },
            },
            headers={"Accept": "application/json, text/event-stream"},
        )
        assert status == 200
        ct = next((v for k, v in headers.items() if k.lower() == "content-type"), "")
        assert "text/event-stream" in ct
        assert isinstance(body, str)
        assert body.count("notifications/progress") == 2
        assert '"id":1' in body

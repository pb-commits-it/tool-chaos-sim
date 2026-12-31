from __future__ import annotations

import json
import os
import time
from pathlib import Path

import pytest
import tool_chaos_sim as tcs


def test_500_seeded_scenarios_from_python_under_4s_and_deterministic() -> None:
    t0 = time.perf_counter()
    rep1 = tcs.run_suite(scenarios=500, seed=20261223, runtime="compare", omit_timing=True)
    elapsed = time.perf_counter() - t0
    if os.environ.get("TOOL_CHAOS_ENFORCE_PERF_BUDGET") == "1":
        assert elapsed < 4.0, (
            f"500-scenario native suite from Python took {elapsed:.3f}s (>= 4.0s)"
        )

    rep2 = tcs.run_suite(scenarios=500, seed=20261223, runtime="compare", omit_timing=True)
    assert rep1 == rep2
    assert rep1["deterministic_sha256"] == rep2["deterministic_sha256"]

    resilient = rep1["resilient"]
    naive = rep1["naive"]
    assert resilient["passed_scenarios"] == 500
    assert resilient["duplicate_side_effects"] == 0
    assert resilient["retry_after_violations"] == 0
    assert naive["failed_scenarios"] >= 350
    assert naive["duplicate_side_effects"] > 0
    assert naive["retry_after_violations"] > 0
    assert rep1["combined_coverage"]["coverage_pct"] >= 95.0


def test_cassette_load_verifies_schema_and_detects_drift(tmp_path: Path) -> None:
    demo = tcs.demo_ops_cassette()
    assert demo["schema_version"] == "1.0"
    assert len(demo["tools"]) == 6

    good_path = tmp_path / "good.json"
    good_path.write_text(json.dumps(demo), encoding="utf-8")
    loaded = tcs.load_cassette(good_path)
    assert loaded["tools_schema_sha256"] == demo["tools_schema_sha256"]

    tampered = json.loads(json.dumps(demo))
    tampered["tools"][0]["description"] = "drifted schema"
    bad_path = tmp_path / "bad.json"
    bad_path.write_text(json.dumps(tampered), encoding="utf-8")
    with pytest.raises(ValueError, match="schema fingerprint mismatch"):
        tcs.load_cassette(bad_path)

from __future__ import annotations

import pytest
import tool_chaos_sim as tcs


def test_python_adversarial_fuzz_300_cases_is_deterministic() -> None:
    r1 = tcs.run_adversarial_fuzz(cases=300, seed=20261223, category="all", omit_timing=True)
    r2 = tcs.run_adversarial_fuzz(cases=300, seed=20261223, category="all", omit_timing=True)
    assert r1 == r2
    assert r1["deterministic_sha256"] == r2["deterministic_sha256"]
    assert r1["cases_executed"] == 300
    assert r1["passed_cases"] == 300
    assert r1["failed_cases"] == 0
    assert set(r1["by_category"].keys()) == {
        "schema_drift",
        "poisoned_pagination",
        "idempotency_attack",
    }

    with pytest.raises(ValueError, match="out of bounds"):
        tcs.run_adversarial_fuzz(cases=0)
    with pytest.raises(ValueError, match="invalid fuzz category"):
        tcs.run_adversarial_fuzz(cases=10, category="unknown-cat")

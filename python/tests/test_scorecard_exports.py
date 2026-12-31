from __future__ import annotations

import copy
import xml.etree.ElementTree as ET
from typing import Any

import pytest
import tool_chaos_sim as tcs


def _assert_structural_sarif_2_1_0(sarif: dict[str, Any]) -> None:
    assert sarif["$schema"] == "https://json.schemastore.org/sarif-2.1.0.json"
    assert sarif["version"] == "2.1.0"
    runs = sarif["runs"]
    assert isinstance(runs, list) and len(runs) == 1
    run = runs[0]
    rules = run["tool"]["driver"]["rules"]
    assert len(rules) == 10
    assert [r["id"] for r in rules] == [f"TCS{i:03d}" for i in range(1, 11)]

    orig = run.get("originalUriBaseIds", {})
    if "%SRCROOT%" in orig:
        assert "uri" not in orig["%SRCROOT%"]
        assert "description" in orig["%SRCROOT%"]

    valid_levels = {"error", "warning", "note", "none"}
    for result in run["results"]:
        ridx = result["ruleIndex"]
        assert 0 <= ridx < len(rules)
        assert rules[ridx]["id"] == result["ruleId"]
        assert result["level"] in valid_levels
        fps = result["partialFingerprints"]
        assert "primaryLocationLineHash" not in fps
        fp = fps["toolChaosSim/v1"]
        assert len(fp) == 64 and all(c in "0123456789abcdef" for c in fp)
        loc = result["locations"][0]["physicalLocation"]["artifactLocation"]
        assert loc["uriBaseId"] == "%SRCROOT%"
        uri = loc["uri"]
        assert not uri.startswith("/")
        assert "/home/" not in uri and "/Users/" not in uri
        assert uri.isascii() and " " not in uri and "#" not in uri and "?" not in uri


def test_python_scorecard_sarif_junit_and_pytest_gate_fixture(
    assert_resilience_gate: Any,
) -> None:
    report = tcs.run_suite(
        scenarios=100,
        seed=20261223,
        runtime="compare",
        omit_timing=True,
        include_details=True,
    )
    res_card = assert_resilience_gate(report, runtime="resilient")
    assert res_card["grade"] == "A"
    assert res_card["gate"]["passed"] is True
    assert sum(d["weight"] for d in res_card["dimensions"]) == 100

    with pytest.raises(tcs.ResilienceGateError) as exc_info:
        assert_resilience_gate(report, runtime="naive")
    assert exc_info.value.scorecard["gate"]["passed"] is False
    assert len(exc_info.value.scorecard["gate"]["failures"]) >= 4

    sarif_naive = tcs.export_sarif(report, runtime="naive")
    _assert_structural_sarif_2_1_0(sarif_naive)
    assert len(sarif_naive["runs"][0]["results"]) > 0

    junit_naive = tcs.export_junit_xml(report, runtime="naive")
    root = ET.fromstring(junit_naive)
    assert root.tag == "testsuites"
    assert int(root.attrib["tests"]) == 100
    assert int(root.attrib["failures"]) > 0


def test_python_xml_1_0_and_sarif_uri_special_char_roundtrip() -> None:
    report = tcs.run_suite(
        scenarios=10,
        seed=20261223,
        runtime="naive",
        omit_timing=True,
        include_details=True,
    )
    mutated = copy.deepcopy(report)
    hostile_name = "café 売上 #1?x=50% <&>\"'\x00\x01\x0b\x1f\ufffe\uffff\t\n\rend"
    mutated["scenarios"][0]["family"] = "café 売上 #1?x=50%"
    mutated["scenarios"][0]["schedule_name"] = hostile_name
    mutated["scenarios"][0]["passed"] = False
    mutated["scenarios"][0]["violations"] = [
        {
            "kind": "duplicate_side_effect",
            "tool": "create_invoice",
            "operation_key": "op<&>\"'\x00\x01\ufffe\uffff\t\n\rkey",
            "commits": 2,
        }
    ]

    sarif = tcs.export_sarif(mutated, runtime="naive")
    _assert_structural_sarif_2_1_0(sarif)
    first_uri = sarif["runs"][0]["results"][0]["locations"][0]["physicalLocation"][
        "artifactLocation"
    ]["uri"]
    assert "%20" in first_uri and "%23" in first_uri and "%3F" in first_uri and "%25" in first_uri

    junit = tcs.export_junit_xml(mutated, runtime="naive")
    # Must parse strictly via stdlib XML 1.0 parser with zero errors and round-trip \t/\n/\r!
    root = ET.fromstring(junit)
    first_tc = root.find("./testsuite/testcase")
    assert first_tc is not None
    tc_name = first_tc.attrib["name"]
    assert "\t\n\r" in tc_name, f"attribute whitespace did not round-trip verbatim: {tc_name!r}"
    assert "\ufffe" not in tc_name and "\uffff" not in tc_name and "\x00" not in tc_name
    failure = first_tc.find("failure")
    assert failure is not None and failure.text is not None
    assert "\r" in failure.text, f"CR in element text did not round-trip verbatim: {failure.text!r}"

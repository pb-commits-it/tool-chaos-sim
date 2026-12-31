#!/usr/bin/env python3
"""Offline stdlib-only benchmark harness for tool-chaos-sim.

Measures v0.1 and v0.2 README / SVG timing rows locally without network access:
  1. Rust CLI 500 scenarios (--runtime resilient)
  2. Rust CLI 500 scenarios (--runtime compare)
  3. Python native run_suite(500, runtime="compare")
  4. Custom Python runtime across 500 scenarios
  5. Loopback HTTP/MCP proxy round-trip (p50 / p95)
  6. Rust CLI DAG 100 scenarios (--runtime compare)
  7. Python ddmin trace shrink (30 calls -> 2 calls)
  8. Python MCP stream/cancel probe suite (10 probes)
  9. Python scorecard + SARIF 2.1.0 + JUnit XML export (500 detailed scenarios)
 10. Python adversarial fuzz suite (300 cases)
"""

from __future__ import annotations

import argparse
import json
import math
import os
import platform
import statistics
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]


def _default_cli_bin() -> Path:
    target_dir = os.environ.get("CARGO_TARGET_DIR")
    base = Path(target_dir) if target_dir else (REPO_ROOT / "target")
    return base / "release" / "tool-chaos-sim"


def _detect_cpu_model() -> str:
    cpuinfo = Path("/proc/cpuinfo")
    if cpuinfo.is_file():
        for line in cpuinfo.read_text("utf-8", errors="ignore").splitlines():
            if line.lower().startswith("model name") and ":" in line:
                return line.split(":", 1)[1].strip()
    return platform.processor() or platform.machine()


def _nearest_rank(samples: list[float], q: float) -> float:
    ordered = sorted(samples)
    if not ordered:
        return 0.0
    rank = max(1, math.ceil(q * len(ordered)))
    return ordered[min(rank - 1, len(ordered) - 1)]


def _summarize_ms(samples_ms: list[float]) -> dict[str, Any]:
    return {
        "trials": len(samples_ms),
        "median_ms": round(statistics.median(samples_ms), 2),
        "min_ms": round(min(samples_ms), 2),
        "max_ms": round(max(samples_ms), 2),
        "samples_ms": [round(x, 2) for x in samples_ms],
    }


def _bench_cmd(cmd: list[str], trials: int) -> list[float]:
    # Single warm-up run so executable pages are resident before timing.
    subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    samples: list[float] = []
    for _ in range(trials):
        t0 = time.perf_counter()
        subprocess.run(cmd, check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        samples.append((time.perf_counter() - t0) * 1000.0)
    return samples


def _bench_cli(cli_bin: Path, scenarios: int, seed: int, runtime: str, trials: int) -> list[float]:
    cmd = [
        str(cli_bin),
        "suite",
        "--scenarios",
        str(scenarios),
        "--seed",
        str(seed),
        "--runtime",
        runtime,
        "--strict",
    ]
    return _bench_cmd(cmd, trials)


def _bench_dag_cli(cli_bin: Path, seed: int, trials: int) -> list[float]:
    cmd = [
        str(cli_bin),
        "dag",
        "--scenarios",
        "100",
        "--seed",
        str(seed),
        "--runtime",
        "compare",
        "--omit-timing",
        "--strict",
    ]
    return _bench_cmd(cmd, trials)


def _python_resilient_agent(task: dict[str, Any], session: Any) -> None:
    """Reference custom Python runtime honoring Retry-After, idempotency, ETag, and bounds."""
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
                    "idempotency_key": f"bench-etag-{order_id}-v{refreshes}",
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
                if nc is None or nc in seen:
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
        raise ValueError(f"unexpected task kind: {kind}")


def _build_30_call_shrink_trace() -> list[dict[str, Any]]:
    trace: list[dict[str, Any]] = [
        {"id": i + 1, "tool": "search_orders", "args": {"query": f"n-{i}"}, "now_ms": i * 25}
        for i in range(14)
    ]
    trace.append(
        {
            "id": 100,
            "tool": "create_invoice",
            "args": {"account_id": "acct-b", "amount_cents": 2500, "idempotency_key": "k-1"},
            "now_ms": 500,
        }
    )
    trace.extend(
        {"id": 200 + i, "tool": "get_order", "args": {"order_id": f"ord-{i}"}, "now_ms": 600 + i}
        for i in range(14)
    )
    trace.append(
        {
            "id": 300,
            "tool": "create_invoice",
            "args": {"account_id": "acct-b", "amount_cents": 2500, "idempotency_key": "k-2"},
            "now_ms": 900,
        }
    )
    return trace


def _bench_python(scenarios: int, seed: int, trials: int, proxy_samples: int) -> dict[str, Any]:
    import tool_chaos_sim as tcs
    from tool_chaos_sim.proxy import SseChaosProxy, post_mcp_json

    # 3. Python native run_suite(500, runtime="compare")
    _ = tcs.run_suite(scenarios=scenarios, seed=seed, runtime="compare", omit_timing=True)
    native_samples: list[float] = []
    for _ in range(trials):
        t0 = time.perf_counter()
        rep = tcs.run_suite(scenarios=scenarios, seed=seed, runtime="compare", omit_timing=True)
        native_samples.append((time.perf_counter() - t0) * 1000.0)
        if rep["resilient"]["passed_scenarios"] != scenarios:
            raise RuntimeError("resilient suite did not pass all scenarios during benchmark")

    # 4. Custom Python runtime across 500 scenarios
    cassette = tcs.demo_ops_cassette()
    scenario_list = tcs.generate_scenarios(count=scenarios, seed=seed)
    _ = tcs.evaluate_python_runtime(
        runtime_name="python_resilient",
        runtime_fn=_python_resilient_agent,
        cassette=cassette,
        scenarios=scenario_list,
    )
    custom_samples: list[float] = []
    for _ in range(trials):
        t0 = time.perf_counter()
        reports = tcs.evaluate_python_runtime(
            runtime_name="python_resilient",
            runtime_fn=_python_resilient_agent,
            cassette=cassette,
            scenarios=scenario_list,
        )
        custom_samples.append((time.perf_counter() - t0) * 1000.0)
        if sum(1 for r in reports if r["passed"]) != scenarios:
            raise RuntimeError("custom Python runtime did not pass all scenarios during benchmark")

    # 5. Loopback HTTP/MCP proxy round-trip (n = proxy_samples)
    schedule = {
        "name": "bench_clean",
        "expected_resolution": "must_recover",
        "rules": [],
    }
    rtt_samples: list[float] = []
    with SseChaosProxy(cassette=cassette, schedule=schedule, seed=seed, baseline_calls=1) as px:
        for i in range(5):
            st, _, _ = post_mcp_json(
                px.mcp_url,
                {"jsonrpc": "2.0", "id": i + 1, "method": "ping"},
            )
            if st != 200:
                raise RuntimeError(f"proxy warmup ping returned HTTP {st}")
        for i in range(proxy_samples):
            t0 = time.perf_counter()
            st, _, _ = post_mcp_json(
                px.mcp_url,
                {"jsonrpc": "2.0", "id": i + 100, "method": "ping"},
            )
            rtt_samples.append((time.perf_counter() - t0) * 1000.0)
            if st != 200:
                raise RuntimeError(f"proxy ping returned HTTP {st}")

    # 7. ddmin trace shrink (30 -> 2)
    shrink_sched = {
        "name": "bench_504",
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
    shrink_trace_in = _build_30_call_shrink_trace()
    _ = tcs.shrink_trace(
        cassette,
        shrink_trace_in,
        shrink_sched,
        seed=42,
        predicate="duplicate_side_effect",
        max_steps=50,
    )
    shrink_samples: list[float] = []
    for _ in range(trials):
        t0 = time.perf_counter()
        sres = tcs.shrink_trace(
            cassette,
            shrink_trace_in,
            shrink_sched,
            seed=42,
            predicate="duplicate_side_effect",
            max_steps=50,
        )
        shrink_samples.append((time.perf_counter() - t0) * 1000.0)
        if sres["minimized_len"] != 2:
            raise RuntimeError("shrink benchmark did not reduce 30-call trace to 2 calls")

    # 8. Stream & cancellation probes (10 probes)
    _ = tcs.run_stream_probes(seed=seed, transport="all", omit_timing=True)
    probe_samples: list[float] = []
    for _ in range(trials):
        t0 = time.perf_counter()
        prep = tcs.run_stream_probes(seed=seed, transport="all", omit_timing=True)
        probe_samples.append((time.perf_counter() - t0) * 1000.0)
        if prep["resilient_failed"] != 0:
            raise RuntimeError("stream probe benchmark reported resilient failure")

    # 9. Scorecard + SARIF 2.1.0 + JUnit XML export on detailed 500-scenario report
    detailed_report = tcs.run_suite(
        scenarios=scenarios,
        seed=seed,
        runtime="compare",
        omit_timing=True,
        include_details=True,
    )
    _ = tcs.build_scorecard(detailed_report, runtime="resilient")
    scorecard_samples: list[float] = []
    for _ in range(trials):
        t0 = time.perf_counter()
        card = tcs.build_scorecard(detailed_report, runtime="resilient")
        _ = tcs.export_sarif(detailed_report, runtime="naive")
        _ = tcs.export_junit_xml(detailed_report, runtime="naive")
        scorecard_samples.append((time.perf_counter() - t0) * 1000.0)
        if not card["gate"]["passed"]:
            raise RuntimeError("scorecard benchmark failed default resilient gate")

    # 10. Adversarial fuzz suite (300 cases)
    _ = tcs.run_adversarial_fuzz(cases=300, seed=seed, category="all", omit_timing=True)
    fuzz_samples: list[float] = []
    for _ in range(trials):
        t0 = time.perf_counter()
        frep = tcs.run_adversarial_fuzz(cases=300, seed=seed, category="all", omit_timing=True)
        fuzz_samples.append((time.perf_counter() - t0) * 1000.0)
        if frep["failed_cases"] != 0:
            raise RuntimeError("adversarial fuzz benchmark reported failing cases")

    return {
        "py_run_suite_compare_ms": _summarize_ms(native_samples),
        "py_custom_runtime_ms": _summarize_ms(custom_samples),
        "loopback_proxy_rtt_ms": {
            "samples": len(rtt_samples),
            "p50_ms": round(_nearest_rank(rtt_samples, 0.50), 2),
            "p95_ms": round(_nearest_rank(rtt_samples, 0.95), 2),
            "min_ms": round(min(rtt_samples), 2),
            "max_ms": round(max(rtt_samples), 2),
        },
        "shrink_30_to_2_ms": _summarize_ms(shrink_samples),
        "stream_probes_ms": _summarize_ms(probe_samples),
        "scorecard_sarif_junit_ms": _summarize_ms(scorecard_samples),
        "fuzz_300_ms": _summarize_ms(fuzz_samples),
    }


def main() -> int:
    ap = argparse.ArgumentParser(description="Run offline tool-chaos-sim timing benchmarks.")
    ap.add_argument(
        "--cli-bin",
        type=Path,
        default=_default_cli_bin(),
        help="Path to compiled release tool-chaos-sim CLI binary",
    )
    ap.add_argument("--scenarios", type=int, default=500, help="Scenarios per suite trial")
    ap.add_argument("--seed", type=int, default=20261223, help="Deterministic PRNG seed")
    ap.add_argument("--trials", type=int, default=10, help="Number of timed trials per row")
    ap.add_argument(
        "--proxy-samples",
        type=int,
        default=100,
        help="Number of loopback SseChaosProxy round-trip samples",
    )
    ap.add_argument(
        "--enforce-budget",
        action="store_true",
        help="Opt-in idle-host budget check: fail if core 500-scenario medians reach >= 4000 ms",
    )
    ap.add_argument("--output", type=Path, help="Optional path to write JSON benchmark artifact")
    args = ap.parse_args()

    cli_bin = args.cli_bin.resolve()
    if not cli_bin.is_file():
        raise FileNotFoundError(
            f"CLI binary not found at {cli_bin}; build with "
            "`cargo build --release` or pass --cli-bin"
        )

    cli_resilient = _bench_cli(cli_bin, args.scenarios, args.seed, "resilient", args.trials)
    cli_compare = _bench_cli(cli_bin, args.scenarios, args.seed, "compare", args.trials)
    dag_compare = _bench_dag_cli(cli_bin, args.seed, args.trials)
    py_metrics = _bench_python(args.scenarios, args.seed, args.trials, args.proxy_samples)

    payload: dict[str, Any] = {
        "schema_version": "1.0",
        "scenarios": args.scenarios,
        "seed": args.seed,
        "host": {
            "cpu_model": _detect_cpu_model(),
            "os": f"{platform.system()} {platform.machine()}",
            "gpu": "not measured",
        },
        "cli_resilient_ms": _summarize_ms(cli_resilient),
        "cli_compare_ms": _summarize_ms(cli_compare),
        "dag_100_compare_ms": _summarize_ms(dag_compare),
        **py_metrics,
    }

    rendered = json.dumps(payload, indent=2) + "\n"
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(rendered, encoding="utf-8")
    else:
        print(rendered, end="")

    if args.enforce_budget:
        budget_rows = (
            "cli_resilient_ms",
            "cli_compare_ms",
            "py_run_suite_compare_ms",
            "py_custom_runtime_ms",
        )
        breaches = [
            f"{row}={payload[row]['median_ms']}ms"
            for row in budget_rows
            if float(payload[row]["median_ms"]) >= 4000.0
        ]
        if breaches:
            print(
                "FAIL: benchmark budget (<4000ms) exceeded: " + ", ".join(breaches),
                file=sys.stderr,
            )
            return 2

    return 0


if __name__ == "__main__":
    raise SystemExit(main())

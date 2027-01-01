# tool-chaos-sim

**Deterministic tool-call fault-injection, cassette replay, and loop-pathology harness for MCP and agent runtimes.**

Test any Model Context Protocol (MCP) or tool-calling runtime offline with `$0` API spend against deterministic seeded failure state machines: `429 Retry-After` storms, truncated JSON payloads, pagination cursor shifts and cycles, `412` stale ETag optimistic concurrency conflicts, `504` post-execution ambiguous drops, oscillating `502`/`503` infinite retry traps, multi-tool dependency DAGs with causal barriers, MCP streaming/cancellation probes, `ddmin` trace shrinking, SARIF 2.1.0 / JUnit XML / JSON resilience scorecards, and adversarial schema/pagination/idempotency fuzzing.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/architecture-plate-dark.svg">
  <img alt="tool-chaos-sim interposing proxy and fault state-machine architecture" src="assets/architecture-plate.svg" width="100%">
</picture>

## Why This Exists

Tool-using runtimes pass happy-path evaluations and then loop in production on a single `502 Bad Gateway`, a shifted `nextCursor`, an unhonored `429 Retry-After` header, or an uncompensated fan-out branch failure — burning token budgets or duplicating non-idempotent writes after an ambiguous `504` timeout. Existing evaluation harnesses grade final text outputs with remote models rather than verifying systems-level retry, idempotency, pagination, ETag, causal-barrier, cancellation, and circuit-breaker invariants offline.

`tool-chaos-sim` interposes directly on JSON-RPC 2.0 MCP transports (`stdio` pipes and loopback HTTP+SSE) and in-process Python/Rust runtimes via a minimal-dependency Rust engine (`tool-chaos-core`: `std::net`/`std::process` transports with zero async or HTTP framework crates, depending only on `serde`, `serde_json`, `sha2`, and `thiserror`) and a self-contained PyO3 `abi3-py312` Python wheel (`tool_chaos_sim`).

## Measured 500-Scenario Chaos Proof (`v0.2.0`)

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/chaos-suite-plate-dark.svg">
  <img alt="Measured 500-scenario retry amplification and step-transition coverage" src="assets/chaos-suite-plate.svg" width="100%">
</picture>

All numbers below were measured offline on CPU (`8-core x86_64 Linux host`, release `v0.2.0`, seed `20261223`; **GPU: not measured**) via `python3 scripts/bench.py --trials 10 --proxy-samples 100`. Wall-clock millisecond timings vary with host CPU and concurrent system load (`< 4.0 s` is an **opt-in idle-host performance budget** enabled via `TOOL_CHAOS_ENFORCE_PERF_BUDGET=1` or `scripts/bench.py --enforce-budget`, not a deterministic invariant); scenario pass/fail counts, `18 / 18` canonical step-transition coverage, retry-amplification quantiles, and `deterministic_sha256` are deterministic invariants:

| Benchmark / Metric | Measured Result | Target / Notes |
|---|---|---|
| Rust CLI 500 scenarios (`--runtime resilient`, 10 trials) | **18.3 ms median** (`18.1–18.5 ms`) | Opt-in `< 4.0 s` idle-host budget |
| Rust CLI 500 scenarios (`--runtime compare`, 1,000 runs, 10 trials) | **50.0 ms median** (`49.3–55.2 ms`) | Opt-in `< 4.0 s` idle-host budget |
| Python `run_suite(500, runtime="compare")` (10 trials) | **46.4 ms median** (`43.9–62.9 ms`) | PyO3 `abi3-py312` native bridge |
| Custom Python runtime across 500 scenarios (10 trials) | **46.2 ms median** (`45.8–48.5 ms`) | `500/500` passed in `pytest` |
| Loopback HTTP/MCP proxy round-trip (`n = 100`) | **0.08 ms p50** / **0.10 ms p95** | Zero-poll blocking `std::net` listener |
| Rust CLI DAG 100 scenarios (`--runtime compare`, 10 trials) | **11.0 ms median** (`10.6–12.1 ms`) | `100/100` resilient pass, causal barriers & fan-out |
| `ddmin` trace shrink (`30 -> 2` calls, 10 trials) | **1.4 ms median** (`1.4–1.5 ms`) | Verified 1-minimal reproducer + minimized cassette |
| MCP stream & cancellation probes (`10` probes, 10 trials) | **160.8 ms median** (`154.7–170.0 ms`) | Live HTTP/SSE & in-process `stdio` cancel/framing probes |
| Scorecard + SARIF 2.1.0 + JUnit XML (`500` detailed runs, 10 trials) | **22.5 ms median** (`21.8–23.1 ms`) | Grade `A` (`97.68`) resilient vs Grade `F` naive |
| Adversarial fuzz suite (`300` seeded cases, 10 trials) | **71.6 ms median** (`70.8–74.4 ms`) | `300/300` schema-drift, pagination, & idempotency checks |
| Canonical step-transition coverage (`compare`, `n = 500`) | **18 / 18 (100.0%)** | Deterministic report SHA-256 `1be617629d17d3a9` |
| `ResilientRuntime` invariants (`n = 500`) | **500/500 pass (100.0%)** | `p50 2.67x` / `p95 5.00x` amp, `0` dup writes, `0` `Retry-After` viol, `15.5%` wasted tokens |
| `NaiveRuntime` invariants (`n = 500`) | **102/500 pass (20.4%)** | `p50 7.33x` / `p95 22.00x` amp, `47` dup writes, `3,003` `Retry-After` viol, `56.3%` wasted tokens |

### Fault-Family Breakdown (`n = 500`, `seed = 20261223`)

| Fault Family | Scenarios | Resilient Pass | Resilient Amp (`p50`/`max`) | Naive Pass | Naive Amp (`p50`/`max`) | Naive Pathology Captured |
|---|---:|---:|---:|---:|---:|---|
| `429 Retry-After` Storm | 72 | 72/72 | `3.00x / 4.00x` | 0/72 | `22.00x / 22.00x` | `1,512` early retries ignoring `Retry-After` |
| Truncated JSON Cuts (5 modes) | 72 | 72/72 | `3.00x / 3.00x` | 54/72 | `3.00x / 22.00x` | Permanent cuts loop until step ceiling |
| Page-Token Shift / Cycle / 410 | 72 | 72/72 | `1.00x / 2.00x` | 24/72 | `1.00x / 11.00x` | Cursor cycle livelocks & unreset `410` loops |
| `412` Stale ETag OCC | 71 | 71/71 | `5.00x / 5.00x` | 0/71 | `22.00x / 22.00x` | Retries stale ETag without re-reading resource |
| `504` Post-Execution Drop | 71 | 71/71 | `2.00x / 3.00x` | 24/71 | `2.00x / 3.00x` | `47` duplicate backend commits on retry |
| `502`/`503` Infinite Retry Trap | 71 | 71/71 | `3.00x / 3.00x` | 0/71 | `22.00x / 22.00x` | Missing circuit breaker burns step & token budgets |
| Composite Multi-Fault Gauntlet | 71 | 71/71 | `2.67x / 2.67x` | 0/71 | `7.33x / 7.33x` | Compound `429` + `412` + `504` cascade |

> **Note:** Demo tools in `fixtures/cassettes/demo_ops_tools.json` (`search_orders`, `get_order`, `list_items`, `update_order`, `create_invoice`, `sync_ledger`) are labeled demo fixtures for offline testing.

## Quickstart

### 1. Rust CLI (Core Suite, DAG, Diff/Shrink, Probes, Scorecards, & Fuzz)

```bash
cargo build --workspace --locked --release

# Run 500 deterministic seeded chaos scenarios (Naive vs Resilient)
OUT="$(mktemp)"
./target/release/tool-chaos-sim suite \
  --scenarios 500 \
  --seed 20261223 \
  --runtime compare \
  --details \
  --omit-timing \
  --strict \
  --output "$OUT"

# Compute weighted JSON resilience scorecard, SARIF 2.1.0, and XML 1.0 JUnit artifacts
./target/release/tool-chaos-sim scorecard \
  --input "$OUT" \
  --runtime resilient \
  --json scorecard.json \
  --sarif report.sarif.json \
  --junit report.junit.xml \
  --enforce-gate
rm -f "$OUT" scorecard.json report.sarif.json report.junit.xml

# Verify a Cassette v1 file and its canonical tools/list SHA-256 fingerprint
./target/release/tool-chaos-sim inspect --cassette fixtures/cassettes/demo_ops_tools.json

# Multi-tool DAG & concurrent fan-out chaos suite with causal barriers (or pass --spec <file>)
./target/release/tool-chaos-sim dag \
  --scenarios 100 \
  --seed 20261223 \
  --runtime compare \
  --omit-timing \
  --strict

# Semantic cassette diff (exits 2 on breaking schema changes with --fail-on-breaking)
./target/release/tool-chaos-sim diff \
  --left fixtures/cassettes/demo_ops_tools.json \
  --right fixtures/cassettes/demo_ops_tools.json \
  --fail-on-breaking

# Bounded ddmin trace shrinker (minimizes a failing trace & exports a verified minimized cassette)
./target/release/tool-chaos-sim shrink \
  --cassette fixtures/cassettes/demo_ops_tools.json \
  --trace failing_trace.json \
  --schedule fixtures/schedules/post_exec_drop_504.json \
  --predicate same-signature \
  --max-evaluations 500 \
  --minimized-cassette minimal_cassette.json

# MCP streaming, cancellation, partial-frame fragmentation, and out-of-order probes
./target/release/tool-chaos-sim probe \
  --seed 20261223 \
  --transport all \
  --omit-timing \
  --strict

# Adversarial schema-drift, poisoned-pagination, and idempotency fuzz corpus
./target/release/tool-chaos-sim fuzz \
  --cases 300 \
  --seed 20261223 \
  --category all \
  --omit-timing \
  --strict
```

### CLI Exit Codes

| Exit Code | Meaning |
|---:|---|
| `0` | Command succeeded and all enforced invariants / quality gates passed |
| `1` | Runtime, filesystem I/O, JSON/schema parsing, or transport error |
| `2` | Enforced policy, invariant, breaking-diff, or quality-gate violation (`--strict`, `--enforce-invariants`, `--enforce-gate`, `--fail-on-breaking`), or CLI argument usage error |

### 2. Record Once, Replay Offline at `$0`

```bash
# Record an upstream MCP stdio server into a verified Cassette v1 file (secrets redacted automatically)
./target/release/tool-chaos-sim record stdio \
  --cassette recorded.json \
  -- python3 -u my_mcp_server.py

# Replay offline over stdio with seeded faults and hard invariant enforcement (exit 2 on violation)
./target/release/tool-chaos-sim replay stdio \
  --cassette fixtures/cassettes/demo_ops_tools.json \
  --schedule fixtures/schedules/post_exec_drop_504.json \
  --seed 42 \
  --report session_report.json \
  --enforce-invariants

# Replay offline over loopback HTTP+SSE (/sse + /message and Streamable POST /mcp)
./target/release/tool-chaos-sim replay sse \
  --listen 127.0.0.1:8787 \
  --cassette fixtures/cassettes/demo_ops_tools.json \
  --schedule fixtures/schedules/composite_gauntlet.json \
  --seed 42 \
  --report sse_report.json \
  --enforce-invariants
```

### 3. Python SDK & `pytest` Plugin (Python 3.12 & 3.13)

The wheel builds with `abi3-py312` (`maturin`), has zero third-party runtime Python dependencies, and registers the `tool_chaos_sim` `pytest` plugin automatically (`chaos_cassette`, `chaos_session_factory`, `assert_chaos_invariants`, and `assert_resilience_gate`):

```python
import tool_chaos_sim as tcs
from tool_chaos_sim.proxy import SseChaosProxy, post_mcp_json

def test_my_runtime_handles_post_exec_drop(chaos_cassette, assert_chaos_invariants):
    schedule = {
        "name": "post_exec_504",
        "expected_resolution": "must_recover",
        "rules": [{
            "tool_pattern": "create_invoice",
            "fault": {
                "kind": "transient_gateway_drop",
                "http_status": 504,
                "fail_attempts": 1,
                "commit_before_drop": True,
            },
        }],
    }
    with SseChaosProxy(cassette=chaos_cassette, schedule=schedule, seed=42) as proxy:
        req = {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "create_invoice",
                "arguments": {
                    "account_id": "acct-demo-1",
                    "amount_cents": 1500,
                    "idempotency_key": "stable-op-1",
                },
            },
        }
        status1, _, _ = post_mcp_json(proxy.mcp_url, req)
        assert status1 == 504
        req["id"] = 2
        status2, _, body2 = post_mcp_json(proxy.mcp_url, req)
        assert status2 == 200
        assert body2["result"]["idempotent_replay"] is True

    assert_chaos_invariants(proxy.report)
```

## Architecture & Security Controls

- **Unified `ChaosSession`:** Both the in-process `SimulationEngine` and live `stdio` / HTTP+SSE proxies share one `FaultMachine`, `InvariantTracker`, and step-transition ledger. Live proxies use atomic two-phase interposition (`begin_live_tool_call` -> upstream -> `complete_live_tool_call`), never forwarding deduplicated replays, `409` conflicts, or schema-invalid calls upstream and never fabricating success on upstream JSON-RPC errors.
- **Multi-Tool DAG & Causal Barriers:** `DagSpec::validate` enforces bounded graph caps (`<= 256` nodes, `<= 4,096` combined edges checked arithmetically before materialization, `<= 64` barriers, `max_retries <= 16`, `<= 4 MiB` spec reads), combined `depends_on` + barrier deadlock detection (`BarrierDeadlock`), early-fail `Quorum` liveness, `FailFastCancel` sibling cancellation & compensation tracking, shared rate-limit buckets, causal cascades, and shared-resource OCC contention.
- **Semantic Diff & Bounded `ddmin` Shrinker:** Detects breaking schema drift and shrinks failing traces under a unified evaluation budget (`max_evaluations`) with fresh-session memoized replay, order/ID/`now_ms` preservation, honest `budget_exhausted` / `is_1_minimal` reporting, and minimized cassette export retaining all resolved interactions.
- **MCP Streaming & Scoped Cancellation:** Keyed by `(ClientScope, JsonRpcId)` across `/message` (`sessionId`), `/mcp` (`Mcp-Session-Id` or single-client sessionless scope), and `stdio`, ignoring unknown/completed/`initialize` cancels, enforcing type-exact IDs (`1 != "1"`), rejecting beyond `1,024` concurrent in-flight requests without eviction, suppressing ghost responses by default (opt-in `-32800` error mode), and supporting chunked fragmentation, `progressToken`-gated progress events, and mid-stream EOF cuts.
- **SARIF 2.1.0, XML 1.0 JUnit, & Quality Gates:** Maps all 10 `ViolationKind` variants (`TCS001..TCS010`) with namespaced `toolChaosSim/v1` fingerprints, RFC 3986 percent-encoded relative `%SRCROOT%` URIs (zero absolute host paths), complete XML 1.0 `Char` escaping (dropping disallowed controls and `U+FFFE`/`U+FFFF`, encoding `\t`/`\n`/`\r` references), and a 5-dimension weighted scorecard gate.
- **Cassette v1 Integrity & Fail-Closed Redaction:** Shared `is_idempotency_key_name` predicate guarantees exact strip/extract parity across snake_case and camelCase spellings with `409 Conflict` on ambiguous multi-key disagreements. Recursive secret redaction and schema validation enforce a `MAX_JSON_RECURSION_DEPTH = 64` guard — failing closed by replacing any over-deep subtree with `[REDACTED]` so deeply nested credentials can never reach recorded cassettes unredacted.
- **Proxy Hardening (`#![forbid(unsafe_code)]`):** Loopback-only `--listen` (`127.0.0.1`/`[::1]`), strict loopback `Host` (`403`) & `Origin` (`403`) checks, `Content-Type: application/json` enforcement (`415`), loopback-only `--upstream` SSRF guard, strict RFC 9112/9110 HTTP/1.1 framing, `4 MiB` body/line caps, `64`-worker concurrency limit, `5 s` per-request deadline, `64`-slot SSE hub with 128-bit `/dev/urandom` session IDs, and shell-free RAII subprocess cleanup.

## Local Offline Verification & Security Checks

Verification runs completely locally without remote workflow runners. `scripts/verify.sh` defaults to strict offline mode (`CARGO_NET_OFFLINE=true`, `UV_OFFLINE=1`, `RUSTUP_AUTO_INSTALL=0`, `UV_PYTHON_DOWNLOADS=never`) so cached environments never silently hit the network:

```bash
# Offline verification (cached Cargo + uv environments):
# shell syntax, rustfmt, clippy at MSRV 1.85.0 AND stable (-D warnings), Rust tests, release build,
# fixture inspect, 500-scenario & v0.2 CLI determinism, ruff, and clean-env Python 3.12 + 3.13 tests
./scripts/verify.sh

# First-time contributors on a fresh clone (allows Cargo & uv to fetch locked dependencies):
CARGO_NET_OFFLINE=false UV_OFFLINE=0 ./scripts/verify.sh

# Optional idle-host <4.0s suite budget enforcement & strict 13-entry top-level tree check:
TOOL_CHAOS_ENFORCE_PERF_BUDGET=1 TOOL_CHAOS_STRICT_TREE=1 ./scripts/verify.sh

# Offline native Python overlay fallback when locked Python dev wheels are not cached locally:
TOOL_CHAOS_OFFLINE_FALLBACK=1 TOOL_CHAOS_STRICT_TREE=1 ./scripts/verify.sh

# gitleaks (git + working tree), cargo-audit, locked pip-audit, and repository hygiene checks
./scripts/security.sh
```

## License

MIT (`LICENSE`). Bundled WOFF2 typography files in `assets/fonts/` (`Instrument Serif`, `Inter Tight`, and `Plate Mono`, a Modified Version derived from IBM Plex Mono without Reserved Font Name) are licensed under the SIL Open Font License 1.1 (`assets/fonts/LICENSE-*.txt`; see `THIRD_PARTY_NOTICES.md`).

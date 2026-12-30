# tool-chaos-sim

**Deterministic tool-call fault-injection, cassette replay, and loop-pathology harness for MCP and agent runtimes.**

Test any Model Context Protocol (MCP) or tool-calling runtime offline with `$0` API spend against deterministic seeded failure state machines: `429 Retry-After` storms, truncated JSON payloads, pagination cursor shifts and cycles, `412` stale ETag optimistic concurrency conflicts, `504` post-execution ambiguous drops, and oscillating `502`/`503` infinite retry traps.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/architecture-plate-dark.svg">
  <img alt="tool-chaos-sim interposing proxy and fault state-machine architecture" src="assets/architecture-plate.svg" width="100%">
</picture>

## Why This Exists

Tool-using runtimes pass happy-path evaluations and then loop in production on a single `502 Bad Gateway`, a shifted `nextCursor`, or an unhonored `429 Retry-After` header — burning token budgets or duplicating non-idempotent writes after an ambiguous `504` timeout. Existing evaluation harnesses grade final text outputs with remote models rather than verifying systems-level retry, idempotency, pagination, ETag, and circuit-breaker invariants offline.

`tool-chaos-sim` interposes directly on JSON-RPC 2.0 MCP transports (`stdio` pipes and loopback HTTP+SSE) and in-process Python/Rust runtimes via a minimal-dependency Rust engine (`tool-chaos-core`: `std::net`/`std::process` transports with zero async or HTTP framework crates, depending only on `serde`, `serde_json`, `sha2`, and `thiserror`) and a self-contained PyO3 `abi3-py312` Python wheel (`tool_chaos_sim`).

## Measured 500-Scenario Chaos Proof

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/chaos-suite-plate-dark.svg">
  <img alt="Measured 500-scenario retry amplification and step-transition coverage" src="assets/chaos-suite-plate.svg" width="100%">
</picture>

All numbers below were measured offline on CPU (`8-core x86_64 Linux host`, release `v0.1.0`, seed `20261223`; **GPU: not measured**) via `python3 scripts/bench.py --trials 10 --proxy-samples 100`. Wall-clock millisecond timings vary with host CPU and concurrent system load; scenario pass/fail counts, `18 / 18` canonical step-transition coverage, retry-amplification quantiles, `deterministic_sha256`, and the `< 4.0 s` local budget gate are deterministic invariants:

| Benchmark / Metric | Measured Result | Target / Notes |
|---|---|---|
| Rust CLI 500 scenarios (`--runtime resilient`, 10 trials) | **25.9 ms median** (`19.0–30.9 ms`) | `< 4.0 s` budget |
| Rust CLI 500 scenarios (`--runtime compare`, 1,000 runs, 10 trials) | **60.1 ms median** (`50.3–82.6 ms`) | `< 4.0 s` budget |
| Python `run_suite(500, runtime="compare")` (10 trials) | **60.8 ms median** (`50.1–71.4 ms`) | PyO3 `abi3-py312` native bridge |
| Custom Python runtime across 500 scenarios (10 trials) | **56.4 ms median** (`47.6–67.4 ms`) | `500/500` passed in `pytest` |
| Loopback HTTP/MCP proxy round-trip (`n = 100`) | **0.12 ms p50** / **0.22 ms p95** | Zero-poll blocking `std::net` listener |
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

### 1. Rust CLI

```bash
cargo build --workspace --locked --release

# Run 500 deterministic seeded chaos scenarios (Naive vs Resilient)
OUT="$(mktemp)"
./target/release/tool-chaos-sim suite \
  --scenarios 500 \
  --seed 20261223 \
  --runtime compare \
  --strict \
  --output "$OUT"
rm -f "$OUT"

# Verify a Cassette v1 file and its canonical tools/list SHA-256 fingerprint
./target/release/tool-chaos-sim inspect --cassette fixtures/cassettes/demo_ops_tools.json
```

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

The wheel builds with `abi3-py312` (`maturin`), has zero third-party runtime Python dependencies, and registers the `tool_chaos_sim` `pytest` plugin automatically:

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
- **Non-Gameable Evaluation:** Task recovery and bounded aborts are verified strictly by the engine from observed tool executions (completed writes, terminal pagination cursors, and observed unrecoverable faults) rather than trusting self-reported runtime return values or caller-emitted transitions.
- **Deterministic PRNG:** Self-contained SplitMix64 + Xoshiro256++ (`crates/tool-chaos-core/src/rng.rs`) with unbiased threshold-modulo rejection sampling and zero OS entropy; `--omit-timing` emits byte-identical JSON reports across repeated runs.
- **Cassette v1 Integrity & Hygiene:** Canonical recursive sorted-key `tools_schema_sha256` detects schema drift; volatile fault keys (`etag`, `if_match`/`ifMatch`, `cursor`, `page_token`/`pageToken`, `idempotency_key`/`idempotencyKey`) are normalized for replay lookup and allowlisted during recursive secret redaction covering credential keys, JWTs, `Bearer`/`Basic` tokens, API keys (`sk-`, `sk_live_`, `ghp_`, `github_pat_`, `xoxb-`, `AKIA`, `ASIA`), PEM private keys, `error.message`, and tool schemas.
- **Proxy Hardening (`#![forbid(unsafe_code)]`):**
  - Loopback-only `--listen` validation (`127.0.0.1` / `[::1]`; rejects `0.0.0.0`), strict loopback `Host` header validation (`403` DNS-rebinding defense), strict loopback `Origin` validation (`403` browser CSRF defense), and `Content-Type: application/json` enforcement (`415` on `POST /mcp` and `POST /message`).
  - Loopback-only `--upstream` SSRF guard (`http://` only, rejects whitespace/`#`/CRLF, rejects non-loopback targets unless `--allow-remote-upstream` is explicitly passed).
  - Strict RFC 9112/9110 HTTP/1.1 framing: exact `HTTP/1.0`/`HTTP/1.1` single-space request line, rejects `obs-fold` headers, rejects whitespace before `:`, rejects duplicate `Content-Length` / `Transfer-Encoding` / `Host`, rejects conflicting `Content-Length` + `Transfer-Encoding`, rejects signed `Content-Length`, enforces CRLF chunked framing & trailer termination, strips hop-by-hop headers on forwarded responses, and parses Streamable HTTP `text/event-stream` upstream replies while forwarding `Mcp-Session-Id`, `MCP-Protocol-Version`, and notifications.
  - Resource limits: bounded `Read::take` caps (`4 MiB` stdio lines, `16 KiB` HTTP headers, `4 MiB` decoded HTTP bodies -> `413`), `64`-worker concurrency limit (`503` on saturation), `5 s` total per-request read deadline (`408` slowloris defense), `64`-slot SSE hub with 128-bit `/dev/urandom` session IDs, `15 s` keepalive heartbeats, and `300 s` idle eviction.
  - Stdio framing & subprocess hygiene: dedicated background upstream stdout reader thread (prevents pipe deadlocks), exact JSON-RPC `id` matching across interleaved upstream notifications and bidirectional server-to-client requests, `Command::new(&argv[0]).args(&argv[1..])` (no shell), and graceful-then-forced RAII child cleanup.

## Local Offline Verification & Security Checks

Verification runs completely locally without remote workflow runners:

```bash
# Format, clippy at MSRV 1.85.0 AND stable (-D warnings), Rust tests, release build,
# fixture inspect, 500-scenario perf (<4s) & SHA-256 determinism, ruff, and clean-env
# Python 3.12 + 3.13 wheel tests (including inline WOFF2 >=8% SVG headroom checks)
./scripts/verify.sh

# gitleaks (git + working tree), cargo-audit, locked pip-audit, and repository hygiene checks
./scripts/security.sh
```

## License

MIT (`LICENSE`). Bundled WOFF2 typography files in `assets/fonts/` (`Instrument Serif`, `Inter Tight`, and `Plate Mono`, a Modified Version derived from IBM Plex Mono without Reserved Font Name) are licensed under the SIL Open Font License 1.1 (`assets/fonts/LICENSE-*.txt`; see `THIRD_PARTY_NOTICES.md`).

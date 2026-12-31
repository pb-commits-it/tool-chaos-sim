"""Self-contained Python context managers for loopback HTTP+SSE and stdio chaos proxies."""

from __future__ import annotations

import json
import urllib.error
import urllib.request
from pathlib import Path
from types import TracebackType
from typing import Any

from tool_chaos_sim import _native


class SseChaosProxy:
    """Context manager running an isolated loopback MCP HTTP+SSE offline replay proxy."""

    def __init__(
        self,
        cassette: dict[str, Any],
        schedule: dict[str, Any],
        listen_addr: str = "127.0.0.1:0",
        seed: int = 42,
        max_steps: int = 20,
        token_budget: int = 10_000,
        baseline_calls: int = 1,
        stream_profile: dict[str, Any] | None = None,
    ) -> None:
        self._cassette_json = json.dumps(cassette)
        self._schedule_json = json.dumps(schedule)
        self._listen_addr = listen_addr
        self._seed = seed
        self._max_steps = max_steps
        self._token_budget = token_budget
        self._baseline_calls = baseline_calls
        self._stream_profile_json = (
            json.dumps(stream_profile) if stream_profile is not None else None
        )
        self._handle: _native.SseReplayProxy | None = None
        self.report: dict[str, Any] | None = None

    def start(self) -> SseChaosProxy:
        self._handle = _native.SseReplayProxy(
            self._cassette_json,
            self._schedule_json,
            self._listen_addr,
            self._seed,
            self._max_steps,
            self._token_budget,
            self._baseline_calls,
            6.0,
            self._stream_profile_json,
        )
        return self

    @property
    def addr(self) -> str:
        if self._handle is None:
            raise RuntimeError("SseChaosProxy has not been started")
        return str(self._handle.addr)

    @property
    def base_url(self) -> str:
        return f"http://{self.addr}"

    @property
    def mcp_url(self) -> str:
        return f"http://{self.addr}/mcp"

    @property
    def sse_url(self) -> str:
        return f"http://{self.addr}/sse"

    def snapshot_report(self) -> dict[str, Any]:
        if self._handle is None:
            raise RuntimeError("SseChaosProxy is not running")
        return json.loads(self._handle.snapshot_report_json())

    def shutdown(self) -> dict[str, Any]:
        if self._handle is None:
            if self.report is not None:
                return self.report
            raise RuntimeError("SseChaosProxy has not been started")
        self.report = json.loads(self._handle.shutdown_json())
        self._handle = None
        return self.report

    def __enter__(self) -> SseChaosProxy:
        return self.start()

    def __exit__(
        self,
        exc_type: type[BaseException] | None,
        exc: BaseException | None,
        tb: TracebackType | None,
    ) -> None:
        if self._handle is not None:
            self.shutdown()


class StdioChaosProxy:
    """Self-contained MCP `stdio` batch record and offline replay helpers."""

    @staticmethod
    def replay_batch(
        lines: list[str],
        cassette: dict[str, Any],
        schedule: dict[str, Any],
        seed: int = 42,
        max_steps: int = 20,
        token_budget: int = 10_000,
        baseline_calls: int = 1,
        enforce_invariants: bool = False,
    ) -> tuple[list[str], dict[str, Any]]:
        out_lines, rep_json = _native.run_stdio_replay_batch(
            lines,
            json.dumps(cassette),
            json.dumps(schedule),
            seed,
            max_steps,
            token_budget,
            baseline_calls,
            enforce_invariants,
        )
        return list(out_lines), json.loads(rep_json)

    @staticmethod
    def record_batch(
        lines: list[str],
        upstream_cmd: list[str],
        cassette_out: str | Path,
    ) -> tuple[list[str], dict[str, Any]]:
        out_lines, cas_json = _native.run_stdio_record_cmd(
            lines,
            upstream_cmd,
            str(cassette_out),
        )
        return list(out_lines), json.loads(cas_json)


def post_mcp_json(
    url: str,
    payload: dict[str, Any],
    headers: dict[str, str] | None = None,
    timeout: float = 5.0,
) -> tuple[int, dict[str, str], Any]:
    """Minimal stdlib JSON POST helper for loopback MCP HTTP/SSE testing."""
    data = json.dumps(payload).encode("utf-8")
    req_headers = {"Content-Type": "application/json", "Accept": "application/json"}
    if headers:
        req_headers.update(headers)
    req = urllib.request.Request(url, data=data, headers=req_headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            try:
                body: Any = json.loads(raw)
            except json.JSONDecodeError:
                body = raw
            return int(resp.status), dict(resp.headers.items()), body
    except urllib.error.HTTPError as err:
        raw = err.read().decode("utf-8", errors="replace")
        try:
            body = json.loads(raw)
        except json.JSONDecodeError:
            body = raw
        return int(err.code), dict(err.headers.items()), body

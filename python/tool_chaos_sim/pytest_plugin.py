"""Pytest plugin providing deterministic MCP chaos fixtures and invariant assertions."""

from __future__ import annotations

from collections.abc import Callable
from typing import Any

import pytest

import tool_chaos_sim as tcs


@pytest.fixture
def chaos_cassette() -> dict[str, Any]:
    """Verified demo operations Cassette v1 fixture."""
    return tcs.demo_ops_cassette()


@pytest.fixture
def chaos_session_factory() -> Callable[..., tcs.ChaosSession]:
    """Factory fixture constructing deterministic `ChaosSession` instances."""

    def _make(
        cassette: dict[str, Any],
        schedule: dict[str, Any],
        *,
        seed: int = 42,
        max_steps: int = 20,
        token_budget: int = 10_000,
        baseline_calls: int = 1,
    ) -> tcs.ChaosSession:
        return tcs.ChaosSession(
            cassette=cassette,
            schedule=schedule,
            seed=seed,
            max_steps=max_steps,
            token_budget=token_budget,
            baseline_calls=baseline_calls,
        )

    return _make


@pytest.fixture
def assert_chaos_invariants() -> Callable[[dict[str, Any]], None]:
    """Fixture returning the invariant assertion helper."""
    return tcs.assert_chaos_invariants


@pytest.fixture
def assert_resilience_gate() -> Callable[..., dict[str, Any]]:
    """Fixture returning the weighted resilience quality-gate assertion helper."""
    return tcs.assert_resilience_gate

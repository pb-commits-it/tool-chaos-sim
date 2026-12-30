#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"
if [ -n "${CARGO_TARGET_DIR:-}" ] && [[ "${CARGO_TARGET_DIR}" != /* ]]; then
  export CARGO_TARGET_DIR="$(pwd)/${CARGO_TARGET_DIR}"
fi
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$ROOT"

MSRV_TOOLCHAIN="${TOOL_CHAOS_MSRV:-1.85.0}"
STABLE_TOOLCHAIN="${TOOL_CHAOS_STABLE:-stable}"

echo "==> [verify] rustfmt check"
cargo +"$STABLE_TOOLCHAIN" fmt --all -- --check

echo "==> [verify] clippy at pinned MSRV ($MSRV_TOOLCHAIN)"
cargo +"$MSRV_TOOLCHAIN" clippy --workspace --all-targets --locked -- -D warnings

echo "==> [verify] clippy at $STABLE_TOOLCHAIN"
cargo +"$STABLE_TOOLCHAIN" clippy --workspace --all-targets --locked -- -D warnings

echo "==> [verify] Rust tests at MSRV ($MSRV_TOOLCHAIN)"
cargo +"$MSRV_TOOLCHAIN" test --workspace --locked

echo "==> [verify] Rust release tests & build at $STABLE_TOOLCHAIN"
cargo +"$STABLE_TOOLCHAIN" test --workspace --locked --release
cargo +"$STABLE_TOOLCHAIN" build --workspace --locked --release

if [ -d "$ROOT/crates/tool-chaos-cli" ]; then
  TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
  BIN="$TARGET_DIR/release/tool-chaos-sim"
  if [ -f "$ROOT/fixtures/cassettes/demo_ops_tools.json" ]; then
    echo "==> [verify] inspect checked-in cassette fixture"
    "$BIN" inspect --cassette "$ROOT/fixtures/cassettes/demo_ops_tools.json" >/dev/null
  fi

  echo "==> [verify] 500-scenario seeded suite perf (<4.0s) & determinism check"
  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "$TMP_DIR"' EXIT

  RUN1="$TMP_DIR/suite1.json"
  RUN2="$TMP_DIR/suite2.json"
  START_NS="$(date +%s%N)"
  "$BIN" suite --scenarios 500 --seed 20261223 --runtime compare --omit-timing --output "$RUN1"
  END_NS="$(date +%s%N)"
  ELAPSED_MS=$(( (END_NS - START_NS) / 1000000 ))
  echo "    500-scenario CLI compare suite elapsed: ${ELAPSED_MS}ms"
  if [ "$ELAPSED_MS" -ge 4000 ]; then
    echo "FAIL: 500-scenario CLI suite took ${ELAPSED_MS}ms (>= 4000ms budget)" >&2
    exit 1
  fi

  "$BIN" suite --scenarios 500 --seed 20261223 --runtime compare --omit-timing --output "$RUN2"
  SHA1="$(sha256sum "$RUN1" | awk '{print $1}')"
  SHA2="$(sha256sum "$RUN2" | awk '{print $1}')"
  if [ "$SHA1" != "$SHA2" ]; then
    echo "FAIL: suite output not byte-identical ($SHA1 != $SHA2)" >&2
    exit 1
  fi
  echo "    deterministic suite sha256: $SHA1"
  rm -rf "$TMP_DIR"
  trap - EXIT
fi

if [ -f "$ROOT/pyproject.toml" ]; then
  if ! command -v uv >/dev/null 2>&1; then
    echo "FAIL: uv is required for Python 3.12/3.13 clean-env verification" >&2
    exit 1
  fi

  WHEEL_DIR="$(mktemp -d)"
  trap 'rm -rf "$WHEEL_DIR"' EXIT

  export UV_LINK_MODE=copy
  echo "==> [verify] build cp312-abi3 wheel with maturin"
  export UV_PYTHON="3.12"
  uv run --locked --python 3.12 maturin build --release --locked --out "$WHEEL_DIR"
  WHEEL_PATH="$(find "$WHEEL_DIR" -maxdepth 1 -name 'tool_chaos_sim-*.whl' | head -n 1)"
  if [ -z "$WHEEL_PATH" ]; then
    echo "FAIL: maturin did not produce a wheel" >&2
    exit 1
  fi

  echo "==> [verify] ruff lint check"
  uv run --locked --python 3.12 ruff check python/ scripts/

  for PYVER in 3.12 3.13; do
    echo "==> [verify] clean-env Python $PYVER wheel install & pytest"
    export UV_PYTHON="$PYVER"
    VENV_DIR="$WHEEL_DIR/venv-$PYVER"
    uv venv --python "$PYVER" "$VENV_DIR"
    REQ_FILE="$WHEEL_DIR/dev-reqs-$PYVER.txt"
    uv export --locked --no-emit-project --only-group dev --format requirements-txt -o "$REQ_FILE"
    uv pip install --python "$VENV_DIR/bin/python" -r "$REQ_FILE"
    uv pip install --python "$VENV_DIR/bin/python" --no-deps "$WHEEL_PATH"
    "$VENV_DIR/bin/pytest" "$ROOT/python/tests" -q --durations=5
  done

  rm -rf "$WHEEL_DIR"
  trap - EXIT
fi

echo "==> [verify] ALL CHECKS PASSED"

#!/usr/bin/env bash
set -euo pipefail

export PATH="$HOME/.cargo/bin:$HOME/.local/bin:$PATH"
export RUSTUP_AUTO_INSTALL="${RUSTUP_AUTO_INSTALL:-0}"
export CARGO_NET_OFFLINE="${CARGO_NET_OFFLINE:-true}"
export UV_OFFLINE="${UV_OFFLINE:-1}"
export UV_PYTHON_DOWNLOADS="${UV_PYTHON_DOWNLOADS:-never}"
export PYTHONDONTWRITEBYTECODE=1

if [ -n "${CARGO_TARGET_DIR:-}" ] && [[ "${CARGO_TARGET_DIR}" != /* ]]; then
  CARGO_TARGET_DIR="$(pwd)/${CARGO_TARGET_DIR}"
  export CARGO_TARGET_DIR
fi
ROOT="$(CDPATH='' cd -- "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CDPATH=''
cd "$ROOT"

MSRV_TOOLCHAIN="${TOOL_CHAOS_MSRV:-1.85.0}"
STABLE_TOOLCHAIN="${TOOL_CHAOS_STABLE:-stable}"

now_ms() {
  python3 -I -B -c 'import time; print(time.monotonic_ns() // 1_000_000)'
}

file_sha256() {
  if command -v sha256sum >/dev/null 2>&1; then
    sha256sum "$1" | awk '{print $1}'
  elif command -v shasum >/dev/null 2>&1; then
    shasum -a 256 "$1" | awk '{print $1}'
  else
    python3 -I -B -c 'import hashlib, pathlib, sys; print(hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest())' "$1"
  fi
}

echo "==> [verify] shell syntax checks"
bash -n "$ROOT/scripts/verify.sh"
bash -n "$ROOT/scripts/security.sh"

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

  echo "==> [verify] 500-scenario seeded suite determinism & timing check"
  TMP_DIR="$(mktemp -d)"
  trap 'rm -rf "$TMP_DIR"' EXIT

  RUN1="$TMP_DIR/suite1.json"
  RUN2="$TMP_DIR/suite2.json"
  START_MS="$(now_ms)"
  "$BIN" suite --scenarios 500 --seed 20261223 --runtime compare --omit-timing --strict --output "$RUN1"
  END_MS="$(now_ms)"
  ELAPSED_MS=$(( END_MS - START_MS ))
  echo "    500-scenario CLI compare suite elapsed: ${ELAPSED_MS}ms"
  if [ "${TOOL_CHAOS_ENFORCE_PERF_BUDGET:-0}" = "1" ] && [ "$ELAPSED_MS" -ge 4000 ]; then
    echo "FAIL: 500-scenario CLI suite took ${ELAPSED_MS}ms (>= 4000ms budget)" >&2
    exit 1
  fi

  "$BIN" suite --scenarios 500 --seed 20261223 --runtime compare --omit-timing --strict --output "$RUN2"
  SHA1="$(file_sha256 "$RUN1")"
  SHA2="$(file_sha256 "$RUN2")"
  if [ "$SHA1" != "$SHA2" ]; then
    echo "FAIL: suite output not byte-identical ($SHA1 != $SHA2)" >&2
    exit 1
  fi
  echo "    deterministic suite sha256: $SHA1"

  echo "==> [verify] v0.2 CLI deterministic checks (dag, diff, shrink, probe, scorecard, fuzz)"
  DAG1="$TMP_DIR/dag1.json"
  DAG2="$TMP_DIR/dag2.json"
  "$BIN" dag --scenarios 20 --seed 20261223 --runtime compare --omit-timing --strict --output "$DAG1"
  "$BIN" dag --scenarios 20 --seed 20261223 --runtime compare --omit-timing --strict --output "$DAG2"
  if [ "$(file_sha256 "$DAG1")" != "$(file_sha256 "$DAG2")" ]; then
    echo "FAIL: dag output not byte-identical" >&2
    exit 1
  fi

  "$BIN" diff \
    --left "$ROOT/fixtures/cassettes/demo_ops_tools.json" \
    --right "$ROOT/fixtures/cassettes/demo_ops_tools.json" \
    --fail-on-breaking >/dev/null

  TRACE_FILE="$TMP_DIR/trace.json"
  cat > "$TRACE_FILE" <<'JSON'
[
  {"id": 1, "tool": "search_orders", "args": {"query": "noise-1"}, "now_ms": 0},
  {"id": 2, "tool": "create_invoice", "args": {"account_id": "acct-v", "amount_cents": 1500, "idempotency_key": "k-1"}, "now_ms": 100},
  {"id": 3, "tool": "get_order", "args": {"order_id": "ord-1"}, "now_ms": 150},
  {"id": 4, "tool": "create_invoice", "args": {"account_id": "acct-v", "amount_cents": 1500, "idempotency_key": "k-2"}, "now_ms": 200}
]
JSON
  MIN_CAS="$TMP_DIR/min_cassette.json"
  "$BIN" shrink \
    --cassette "$ROOT/fixtures/cassettes/demo_ops_tools.json" \
    --trace "$TRACE_FILE" \
    --schedule "$ROOT/fixtures/schedules/post_exec_drop_504.json" \
    --seed 42 \
    --predicate duplicate_side_effect \
    --output "$TMP_DIR/shrink.json" \
    --minimized-cassette "$MIN_CAS"
  "$BIN" inspect --cassette "$MIN_CAS" >/dev/null

  PROBE1="$TMP_DIR/probe1.json"
  PROBE2="$TMP_DIR/probe2.json"
  "$BIN" probe --seed 20261223 --transport all --omit-timing --strict --output "$PROBE1"
  "$BIN" probe --seed 20261223 --transport all --omit-timing --strict --output "$PROBE2"
  if [ "$(file_sha256 "$PROBE1")" != "$(file_sha256 "$PROBE2")" ]; then
    echo "FAIL: probe output not byte-identical" >&2
    exit 1
  fi

  "$BIN" scorecard \
    --input "$RUN1" \
    --runtime resilient \
    --json "$TMP_DIR/scorecard.json" \
    --sarif "$TMP_DIR/report.sarif.json" \
    --junit "$TMP_DIR/report.junit.xml" \
    --enforce-gate

  FUZZ1="$TMP_DIR/fuzz1.json"
  FUZZ2="$TMP_DIR/fuzz2.json"
  "$BIN" fuzz --cases 90 --seed 20261223 --category all --omit-timing --strict --output "$FUZZ1"
  "$BIN" fuzz --cases 90 --seed 20261223 --category all --omit-timing --strict --output "$FUZZ2"
  if [ "$(file_sha256 "$FUZZ1")" != "$(file_sha256 "$FUZZ2")" ]; then
    echo "FAIL: fuzz output not byte-identical" >&2
    exit 1
  fi

  rm -rf "$TMP_DIR"
  trap - EXIT
fi

if [ -f "$ROOT/pyproject.toml" ]; then
  WHEEL_DIR="$(mktemp -d)"
  trap 'rm -rf "$WHEEL_DIR"' EXIT
  export UV_PROJECT_ENVIRONMENT="$WHEEL_DIR/build-venv"
  export UV_LINK_MODE=copy

  if [ "${TOOL_CHAOS_OFFLINE_FALLBACK:-0}" = "1" ]; then
    echo "==> [verify] offline native Python extension overlay & pytest"
    cargo +"$STABLE_TOOLCHAIN" build -p tool-chaos-py --release --locked
    TARGET_DIR="${CARGO_TARGET_DIR:-$ROOT/target}"
    NATIVE_LIB=""
    if [ -f "$TARGET_DIR/release/lib_native.so" ]; then
      NATIVE_LIB="$TARGET_DIR/release/lib_native.so"
    elif [ -f "$TARGET_DIR/release/lib_native.dylib" ]; then
      NATIVE_LIB="$TARGET_DIR/release/lib_native.dylib"
    else
      echo "FAIL: compiled tool-chaos-py native library not found in $TARGET_DIR/release" >&2
      exit 1
    fi

    PY_OVERLAY="$WHEEL_DIR/py_overlay"
    mkdir -p "$PY_OVERLAY"
    cp -r "$ROOT/python/tool_chaos_sim" "$PY_OVERLAY/tool_chaos_sim"
    cp "$NATIVE_LIB" "$PY_OVERLAY/tool_chaos_sim/_native.abi3.so"

    PYTHONPATH="$PY_OVERLAY" PYTHONDONTWRITEBYTECODE=1 \
      python3 -B -m pytest \
        -p no:cacheprovider \
        -p tool_chaos_sim.pytest_plugin \
        "$ROOT/python/tests" \
        --ignore="$ROOT/python/tests/test_svg_headroom.py" \
        -q --durations=5
  else
    if command -v uv >/dev/null 2>&1; then
      :
    else
      echo "FAIL: uv is required for Python 3.12/3.13 clean-env verification" >&2
      exit 1
    fi

    echo "==> [verify] ruff lint check"
    uv run --locked --python 3.12 ruff check --no-cache python/ scripts/

    echo "==> [verify] build cp312-abi3 wheel with maturin"
    export UV_PYTHON="3.12"
    uv run --locked --python 3.12 maturin build --release --locked --out "$WHEEL_DIR"

    shopt -s nullglob
    WHEELS=("$WHEEL_DIR"/tool_chaos_sim-*.whl)
    shopt -u nullglob
    if [ "${#WHEELS[@]}" -ne 1 ]; then
      echo "FAIL: expected 1 maturin wheel, found ${#WHEELS[@]}" >&2
      exit 1
    fi
    WHEEL_PATH="${WHEELS[0]}"

    for PYVER in 3.12 3.13; do
      echo "==> [verify] clean-env Python $PYVER wheel install & pytest"
      export UV_PYTHON="$PYVER"
      VENV_DIR="$WHEEL_DIR/venv-$PYVER"
      uv venv --python "$PYVER" "$VENV_DIR"
      REQ_FILE="$WHEEL_DIR/dev-reqs-$PYVER.txt"
      uv export --locked --no-emit-project --only-group dev --format requirements-txt -o "$REQ_FILE"
      uv pip install --python "$VENV_DIR/bin/python" -r "$REQ_FILE"
      uv pip install --python "$VENV_DIR/bin/python" --no-deps "$WHEEL_PATH"
      PYTHONDONTWRITEBYTECODE=1 "$VENV_DIR/bin/pytest" -p no:cacheprovider "$ROOT/python/tests" -q --durations=5
    done
  fi

  rm -rf "$WHEEL_DIR"
  trap - EXIT
fi

echo "==> [verify] ALL CHECKS PASSED"

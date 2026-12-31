"""Repository hygiene invariants that work on both git checkouts and archive exports."""

from __future__ import annotations

import os
import re
from collections.abc import Iterator
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parents[2]
SELF_PATH = Path(__file__).resolve()

STRICT_TOP_LEVEL_ALLOWLIST = frozenset(
    {
        ".gitignore",
        "Cargo.lock",
        "Cargo.toml",
        "LICENSE",
        "README.md",
        "THIRD_PARTY_NOTICES.md",
        "assets",
        "crates",
        "fixtures",
        "pyproject.toml",
        "python",
        "scripts",
        "uv.lock",
    }
)

SKIP_DIRS = {
    ".git",
    "target",
    "__pycache__",
    ".venv",
    ".pytest_cache",
    ".ruff_cache",
    ".toolchain",
    "dist",
    "build",
    "docs",
}
BINARY_EXTS = {".woff2", ".ttf", ".otf", ".png", ".jpg", ".jpeg", ".webp", ".ico", ".whl", ".so"}
LOCKFILES = {"Cargo.lock", "uv.lock"}
WOFF2_DATA_URI_RE = re.compile(r"data:font/woff2;base64,[A-Za-z0-9+/=\s]+")


def _iter_repo_text_files(*, include_self: bool = False) -> Iterator[Path]:
    for dirpath, dirnames, filenames in os.walk(REPO_ROOT):
        dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)
        base = Path(dirpath)
        for fname in sorted(filenames):
            if fname == ".git":
                continue
            path = base / fname
            if path.suffix.lower() in BINARY_EXTS or path.name in LOCKFILES:
                continue
            if not include_self and path.resolve() == SELF_PATH:
                continue
            yield path


def _read_scannable_text(path: Path) -> str:
    text = path.read_text("utf-8", errors="ignore")
    if path.suffix.lower() == ".svg":
        text = WOFF2_DATA_URI_RE.sub("", text)
    return text


def test_no_github_dir_or_hosted_ci_wording() -> None:
    """Repo must have no .github directory and no hosted CI wording in docs/scripts/SVGs."""
    assert not (REPO_ROOT / ".github").exists(), ".github directory must not exist"

    for dirpath, dirnames, _filenames in os.walk(REPO_ROOT):
        rel = Path(dirpath).relative_to(REPO_ROOT)
        assert ".github" not in rel.parts, f"unexpected .github path: {rel}"
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS]

    ci_re = re.compile(r"\bCI\b")
    hits: list[str] = []
    for path in _iter_repo_text_files():
        rel_str = path.relative_to(REPO_ROOT).as_posix()
        if not (
            path.suffix.lower() in {".md", ".svg", ".sh", ".py"}
            and (
                path.parent == REPO_ROOT
                or rel_str.startswith(("scripts/", "assets/"))
            )
        ):
            continue
        for lineno, line in enumerate(_read_scannable_text(path).splitlines(), 1):
            if ci_re.search(line):
                hits.append(f"{rel_str}:{lineno}: {line.strip()}")

    assert not hits, "hosted CI wording found:\n" + "\n".join(hits)


def test_no_pure_std_overclaim() -> None:
    """Docs, scripts, SVGs, and Rust sources must not overclaim a pure-std engine."""
    pure_std_re = re.compile(r"pure[-_ `]*std", re.IGNORECASE)
    hits: list[str] = []
    for path in _iter_repo_text_files():
        rel_str = path.relative_to(REPO_ROOT).as_posix()
        for lineno, line in enumerate(_read_scannable_text(path).splitlines(), 1):
            if pure_std_re.search(line):
                hits.append(f"{rel_str}:{lineno}: {line.strip()}")

    assert not hits, "pure-std overclaim found:\n" + "\n".join(hits)


def test_no_internal_review_finding_ids() -> None:
    """Source and test files must not retain internal review-finding prefixes or case codes."""
    patterns = [
        re.compile(r"fn (?:[hmlc](?:_n)?\d+_)+"),
        re.compile(r"(?://|#)\s*(?:Case\s+)?[CHML](?:-?N?-?)\d+\b"),
        re.compile(r"Case [CHML]-\d+"),
    ]
    hits: list[str] = []
    for path in _iter_repo_text_files():
        if path.suffix.lower() not in {".rs", ".py", ".sh"}:
            continue
        rel_str = path.relative_to(REPO_ROOT).as_posix()
        for lineno, line in enumerate(_read_scannable_text(path).splitlines(), 1):
            if any(rx.search(line) for rx in patterns):
                hits.append(f"{rel_str}:{lineno}: {line.strip()}")

    assert not hits, "internal review-finding IDs found:\n" + "\n".join(hits)


def test_verify_sh_respects_cargo_target_dir() -> None:
    """scripts/verify.sh must resolve relative CARGO_TARGET_DIR and locate BIN via it."""
    verify_text = (REPO_ROOT / "scripts" / "verify.sh").read_text("utf-8")
    assert 'BIN="$ROOT/target/release/tool-chaos-sim"' not in verify_text, (
        "scripts/verify.sh hardcodes $ROOT/target/release/tool-chaos-sim"
    )
    assert "CARGO_TARGET_DIR" in verify_text, "scripts/verify.sh must respect CARGO_TARGET_DIR"
    assert re.search(
        r'TARGET_DIR="\$\{CARGO_TARGET_DIR:-\$ROOT/target\}"',
        verify_text,
    ), "scripts/verify.sh must derive TARGET_DIR from CARGO_TARGET_DIR"
    assert re.search(
        r'BIN="\$TARGET_DIR/release/tool-chaos-sim"',
        verify_text,
    ), "scripts/verify.sh must derive BIN from TARGET_DIR"
    cd_idx = verify_text.find('cd "$ROOT"')
    rel_idx = verify_text.find("!= /*")
    assert rel_idx != -1 and rel_idx < cd_idx, (
        "scripts/verify.sh must resolve relative CARGO_TARGET_DIR before cd \"$ROOT\""
    )


def test_docs_and_svgs_use_neutral_host_metadata() -> None:
    """README and SVGs must not embed live host load-average snapshots."""
    load_re = re.compile(r"1-minute host load|loadavg|load average", re.IGNORECASE)
    targets = [
        REPO_ROOT / "README.md",
        REPO_ROOT / "assets" / "architecture-plate.svg",
        REPO_ROOT / "assets" / "architecture-plate-dark.svg",
        REPO_ROOT / "assets" / "chaos-suite-plate.svg",
        REPO_ROOT / "assets" / "chaos-suite-plate-dark.svg",
    ]
    hits: list[str] = []
    for path in targets:
        rel_str = path.relative_to(REPO_ROOT).as_posix()
        for lineno, line in enumerate(_read_scannable_text(path).splitlines(), 1):
            if load_re.search(line):
                hits.append(f"{rel_str}:{lineno}: {line.strip()}")

    assert not hits, "live host load-average snapshot found in docs/SVGs:\n" + "\n".join(hits)


def _assert_strict_top_level_tree(root: Path) -> None:
    observed = {entry.name for entry in root.iterdir() if entry.name != ".git"}
    unexpected = sorted(observed - STRICT_TOP_LEVEL_ALLOWLIST)
    missing = sorted(STRICT_TOP_LEVEL_ALLOWLIST - observed)
    assert not unexpected and not missing, (
        f"strict top-level tree mismatch (unexpected={unexpected}, missing={missing})"
    )


def test_strict_top_level_tree_allowlist() -> None:
    """When TOOL_CHAOS_STRICT_TREE=1 is set, REPO_ROOT must match the exact 13-entry allowlist."""
    if os.environ.get("TOOL_CHAOS_STRICT_TREE") != "1":
        return
    _assert_strict_top_level_tree(REPO_ROOT)


def test_strict_top_level_tree_rejects_unexpected_entry(tmp_path: Path) -> None:
    """Negative control proving strict top-level tree check fails closed on stray entries."""
    dir_entries = {"assets", "crates", "fixtures", "python", "scripts"}
    for name in STRICT_TOP_LEVEL_ALLOWLIST:
        p = tmp_path / name
        if name in dir_entries:
            p.mkdir()
        else:
            p.write_text("", encoding="utf-8")

    _assert_strict_top_level_tree(tmp_path)

    for rogue_name, is_dir in (
        ("rogue.txt", False),
        (".pytest_cache", True),
        ("docs", True),
        (".github", True),
    ):
        rogue = tmp_path / rogue_name
        if is_dir:
            rogue.mkdir()
        else:
            rogue.write_text("unexpected", encoding="utf-8")
        try:
            with pytest.raises(AssertionError, match="strict top-level tree mismatch"):
                _assert_strict_top_level_tree(tmp_path)
        finally:
            if is_dir:
                rogue.rmdir()
            else:
                rogue.unlink()

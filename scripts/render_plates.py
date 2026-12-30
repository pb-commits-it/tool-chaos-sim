#!/usr/bin/env python3
"""Render deterministic light and dark SVG plates from real suite JSON output.

Embeds bundled WOFF2 fonts (`Instrument Serif`, `Inter Tight`, `Plate Mono`) inline
as base64 `@font-face` data URIs alongside XML-safe SIL OFL 1.1 `<metadata>` notices
so every SVG renders identically offline.
"""

from __future__ import annotations

import argparse
import base64
import html
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

REPO_ROOT = Path(__file__).resolve().parents[1]
FONTS_DIR = REPO_ROOT / "assets" / "fonts"


@dataclass(frozen=True)
class Theme:
    name: str
    bg: str
    panel: str
    panel_alt: str
    rule: str
    grid: str
    ink: str
    muted: str
    cyan: str
    cyan_soft: str
    vermilion: str
    vermilion_soft: str
    vermilion_text: str


LIGHT = Theme(
    name="light",
    bg="#EDEBE6",
    panel="#E5E2DA",
    panel_alt="#DEDAD0",
    rule="#BEB9AD",
    grid="#D5D0C5",
    ink="#1B1B22",
    muted="#4E4E5A",
    cyan="#1F3FA8",
    cyan_soft="#C7D2F0",
    vermilion="#D8432A",
    vermilion_soft="#F1CFC7",
    vermilion_text="#A82D18",
)

DARK = Theme(
    name="dark",
    bg="#0A1834",
    panel="#102247",
    panel_alt="#152B57",
    rule="#2A467A",
    grid="#19315D",
    ink="#E9E6DD",
    muted="#A8B5CD",
    cyan="#74A9FF",
    cyan_soft="#1B3A70",
    vermilion="#EE5C40",
    vermilion_soft="#4D2426",
    vermilion_text="#FF7E66",
)


def _b64_font(filename: str) -> str:
    raw = (FONTS_DIR / filename).read_bytes()
    return base64.b64encode(raw).decode("ascii")


def embedded_font_license_metadata() -> str:
    """Return an XML-safe SVG `<metadata id="font-license">` element with SIL OFL 1.1 notices."""
    license_files = [
        ("Instrument Serif", FONTS_DIR / "LICENSE-instrument-serif.txt"),
        ("Inter Tight", FONTS_DIR / "LICENSE-inter-tight.txt"),
        ("Plate Mono", FONTS_DIR / "LICENSE-plate-mono.txt"),
    ]
    headers: list[str] = []
    ofl_body = ""
    for label, path in license_files:
        lines = path.read_text("utf-8").splitlines()
        body_start = next(
            i for i, line in enumerate(lines) if "This Font Software is licensed under" in line
        )
        hdr = "\n".join(line.strip() for line in lines[:body_start] if line.strip())
        headers.append(f"[{label}]\n{hdr}")
        if not ofl_body:
            ofl_body = "\n".join(lines[body_start:]).strip()

    notice = (
        "Embedded WOFF2 Font Notices (SIL Open Font License, Version 1.1)\n\n"
        + "\n\n".join(headers)
        + "\n\n"
        + ofl_body
    )
    escaped = html.escape(notice, quote=False)
    return f'  <metadata id="font-license">\n{escaped}\n  </metadata>'


def embedded_font_style() -> str:
    """Return an SVG `<style>` block embedding all 5 bundled WOFF2 font faces inline."""
    faces = [
        ("Instrument Serif", 400, "instrument-serif-latin-400-normal.woff2"),
        ("Inter Tight", 400, "inter-tight-latin-400-normal.woff2"),
        ("Inter Tight", 600, "inter-tight-latin-600-normal.woff2"),
        ("Plate Mono", 400, "plate-mono-latin-400-normal.woff2"),
        ("Plate Mono", 600, "plate-mono-latin-600-normal.woff2"),
    ]
    rules = []
    for fam, weight, fname in faces:
        b64 = _b64_font(fname)
        rules.append(
            f"@font-face {{ font-family: '{fam}'; font-style: normal; font-weight: {weight}; "
            f"src: url(data:font/woff2;base64,{b64}) format('woff2'); }}"
        )
    return "  <style>\n    " + "\n    ".join(rules) + "\n  </style>"


def _t(
    x: float,
    y: float,
    text: str,
    *,
    family: str,
    size: float,
    fill: str,
    max_width: float,
    weight: int = 400,
    anchor: str = "start",
    letter_spacing: float = 0.0,
    extra_attrs: str = "",
) -> str:
    esc = html.escape(text, quote=False)
    ls_attr = f' letter-spacing="{letter_spacing}"' if letter_spacing else ""
    extra = f" {extra_attrs}" if extra_attrs else ""
    return (
        f'  <text x="{x:.1f}" y="{y:.1f}" font-family="{family}" font-weight="{weight}" '
        f'font-size="{size:.1f}" fill="{fill}" text-anchor="{anchor}"{ls_attr} '
        f'data-max-width="{max_width:.1f}"{extra}>{esc}</text>'
    )


def render_architecture_plate(theme: Theme, release_label: str = "v0.1.0") -> str:
    """Render the system interposition & fault-FSM blueprint SVG."""
    w, h = 1200, 620
    rev_text = f"REV {release_label.removeprefix('v')}"
    out: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" '
        f'width="{w}" height="{h}" role="img" '
        f'aria-label="tool-chaos-sim interposing proxy and fault state-machine architecture">',
        embedded_font_license_metadata(),
        embedded_font_style(),
        "  <defs>",
        f'    <marker id="arr-cyan" viewBox="0 0 10 10" refX="8" refY="5" '
        f'markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
        f'<path d="M 0 1 L 10 5 L 0 9 z" fill="{theme.cyan}"/></marker>',
        f'    <marker id="arr-ink" viewBox="0 0 10 10" refX="8" refY="5" '
        f'markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
        f'<path d="M 0 1 L 10 5 L 0 9 z" fill="{theme.muted}"/></marker>',
        f'    <marker id="arr-verm" viewBox="0 0 10 10" refX="8" refY="5" '
        f'markerWidth="7" markerHeight="7" orient="auto-start-reverse">'
        f'<path d="M 0 1 L 10 5 L 0 9 z" fill="{theme.vermilion}"/></marker>',
        "  </defs>",
        f'  <rect x="0" y="0" width="{w}" height="{h}" fill="{theme.bg}"/>',
        # Outer frame hairline
        f'  <rect x="24" y="24" width="{w - 48}" height="{h - 48}" fill="none" '
        f'stroke="{theme.rule}" stroke-width="1"/>',
    ]

    # Subtle engineering dot/hairline grid inside main diagram field
    for gx in range(60, 1160, 80):
        out.append(
            f'  <line x1="{gx}" y1="112" x2="{gx}" y2="528" '
            f'stroke="{theme.grid}" stroke-width="0.6" stroke-dasharray="2 6"/>'
        )

    # Header block
    out.append(
        _t(
            48,
            66,
            "Deterministic Tool-Call Fault-Injection & Replay Architecture",
            family="Instrument Serif",
            size=30,
            fill=theme.ink,
            max_width=760,
        )
    )
    out.append(
        _t(
            48,
            92,
            "JSON-RPC 2.0 interposition across MCP stdio pipes and loopback HTTP+SSE "
            "with zero-spend offline replay",
            family="Inter Tight",
            size=13.5,
            fill=theme.muted,
            max_width=860,
        )
    )
    out.append(
        _t(
            1152,
            62,
            rev_text,
            family="Plate Mono",
            size=11,
            weight=600,
            fill=theme.cyan,
            anchor="end",
            max_width=240,
            letter_spacing=0.6,
        )
    )
    out.append(
        _t(
            1152,
            82,
            "LOOPBACK ONLY · $0 OFFLINE",
            family="Plate Mono",
            size=10.5,
            fill=theme.muted,
            anchor="end",
            max_width=260,
            letter_spacing=0.5,
        )
    )
    out.append(
        f'  <line x1="24" y1="108" x2="{w - 24}" y2="108" stroke="{theme.rule}" stroke-width="1"/>'
    )

    # Column 1: Agent / Tool Runtime (left)
    out.append(
        f'  <rect x="48" y="148" width="224" height="332" rx="4" '
        f'fill="{theme.panel}" stroke="{theme.rule}" stroke-width="1.2"/>'
    )
    out.append(
        _t(
            64,
            174,
            "01 / CLIENT RUNTIME",
            family="Plate Mono",
            size=10.5,
            weight=600,
            fill=theme.cyan,
            max_width=192,
            letter_spacing=0.6,
        )
    )
    out.append(
        _t(
            64,
            200,
            "Agent or MCP Harness",
            family="Inter Tight",
            size=16,
            weight=600,
            fill=theme.ink,
            max_width=192,
        )
    )
    client_boxes = [
        (224, "MCP Stdio Client", "Line-delimited JSON-RPC 2.0"),
        (298, "MCP HTTP+SSE Client", "/sse + /message · POST /mcp"),
        (372, "Python pytest SDK", "PyO3 abi3-py312 native bridge"),
    ]
    for cy, title, sub in client_boxes:
        out.append(
            f'  <rect x="64" y="{cy}" width="192" height="58" rx="3" '
            f'fill="{theme.bg}" stroke="{theme.rule}" stroke-width="1"/>'
        )
        out.append(
            _t(
                76,
                cy + 24,
                title,
                family="Inter Tight",
                size=13,
                weight=600,
                fill=theme.ink,
                max_width=168,
            )
        )
        out.append(
            _t(
                76,
                cy + 44,
                sub,
                family="Plate Mono",
                size=9.0,
                fill=theme.muted,
                max_width=172,
            )
        )

    # Arrows Client -> Interposing Engine
    out.append(
        f'  <line x1="272" y1="252" x2="328" y2="252" stroke="{theme.cyan}" '
        f'stroke-width="1.8" marker-end="url(#arr-cyan)"/>'
    )
    out.append(
        f'  <line x1="328" y1="312" x2="272" y2="312" stroke="{theme.vermilion}" '
        f'stroke-width="1.6" stroke-dasharray="5 3" marker-end="url(#arr-verm)"/>'
    )
    out.append(
        _t(
            300,
            242,
            "calls",
            family="Plate Mono",
            size=9.5,
            fill=theme.cyan,
            anchor="middle",
            max_width=52,
        )
    )
    out.append(
        _t(
            300,
            330,
            "faults",
            family="Plate Mono",
            size=9.5,
            fill=theme.vermilion_text,
            anchor="middle",
            max_width=52,
        )
    )

    # Column 2: Central Hero Trust-Boundary Box (tool-chaos-sim core)
    out.append(
        f'  <rect x="332" y="132" width="536" height="372" rx="5" '
        f'fill="{theme.panel}" stroke="{theme.cyan}" stroke-width="1.5" stroke-dasharray="6 4"/>'
    )
    out.append(
        _t(
            352,
            158,
            "02 / INTERPOSING CHAOS ENGINE (LOCAL LOOPBACK TRUST BOUNDARY)",
            family="Plate Mono",
            size=10.5,
            weight=600,
            fill=theme.cyan,
            max_width=496,
            letter_spacing=0.6,
        )
    )

    # Sub-block A: Transport Interposition
    out.append(
        f'  <rect x="352" y="174" width="236" height="142" rx="3" '
        f'fill="{theme.bg}" stroke="{theme.rule}" stroke-width="1"/>'
    )
    out.append(
        _t(
            366,
            198,
            "Protocol & Transport Proxy",
            family="Inter Tight",
            size=13.5,
            weight=600,
            fill=theme.ink,
            max_width=208,
        )
    )
    transport_lines = [
        "• stdio: 4 MiB cap + id match",
        "• Strict RFC 9112 HTTP/1.1",
        "• 64-worker cap · 64 SSE hub",
        "• 127.0.0.1 + Host/Origin 403",
        "• 128-bit SSE ID · 5s deadline",
    ]
    for idx, line in enumerate(transport_lines):
        out.append(
            _t(
                366,
                222 + idx * 19,
                line,
                family="Plate Mono",
                size=10,
                fill=theme.muted,
                max_width=210,
            )
        )

    # Sub-block B: Cassette v1 Store
    out.append(
        f'  <rect x="608" y="174" width="240" height="142" rx="3" '
        f'fill="{theme.bg}" stroke="{theme.rule}" stroke-width="1"/>'
    )
    out.append(
        _t(
            622,
            198,
            "Cassette v1 & Schema Lock",
            family="Inter Tight",
            size=13.5,
            weight=600,
            fill=theme.ink,
            max_width=212,
        )
    )
    cassette_lines = [
        "• tools/list SHA-256 lock",
        "• JSON-Schema subset check",
        "• Volatile-key lookup norm",
        "• Key/JWT/Bearer redactor",
        "• Offline initialize + ping",
    ]
    for idx, line in enumerate(cassette_lines):
        out.append(
            _t(
                622,
                222 + idx * 19,
                line,
                family="Plate Mono",
                size=10,
                fill=theme.muted,
                max_width=212,
            )
        )

    # Sub-block C: Seeded Fault FSM
    out.append(
        f'  <rect x="352" y="334" width="236" height="152" rx="3" '
        f'fill="{theme.bg}" stroke="{theme.vermilion}" stroke-width="1.2"/>'
    )
    out.append(
        _t(
            366,
            358,
            "Seeded Fault State Machines",
            family="Inter Tight",
            size=13.5,
            weight=600,
            fill=theme.vermilion_text,
            max_width=208,
        )
    )
    fsm_lines = [
        "• 429 Retry-After storms",
        "• 5 JSON truncation cuts",
        "• Page-token shift / cycle",
        "• 412 Stale ETag OCC bumps",
        "• 504 Post-exec commit drop",
        "• 502/503 Infinite retry trap",
    ]
    for idx, line in enumerate(fsm_lines):
        out.append(
            _t(
                366,
                380 + idx * 17,
                line,
                family="Plate Mono",
                size=9.8,
                fill=theme.ink,
                max_width=210,
            )
        )

    # Sub-block D: Invariants & Telemetry
    out.append(
        f'  <rect x="608" y="334" width="240" height="152" rx="3" '
        f'fill="{theme.bg}" stroke="{theme.cyan}" stroke-width="1.2"/>'
    )
    out.append(
        _t(
            622,
            358,
            "ChaosSession Invariants",
            family="Inter Tight",
            size=13.5,
            weight=600,
            fill=theme.cyan,
            max_width=212,
        )
    )
    inv_lines = [
        "• max_steps & token_budget",
        "• Idempotency ledger + 409",
        "• Retry-After clock check",
        "• Cursor cycle & ETag thrash",
        "• 18-state transition matrix",
        "• Retry-amp p50 / p95 / max",
    ]
    for idx, line in enumerate(inv_lines):
        out.append(
            _t(
                622,
                380 + idx * 17,
                line,
                family="Plate Mono",
                size=9.8,
                fill=theme.ink,
                max_width=212,
            )
        )

    # Arrows Center -> Right Column
    out.append(
        f'  <line x1="868" y1="226" x2="924" y2="226" stroke="{theme.muted}" '
        f'stroke-width="1.6" stroke-dasharray="4 3" marker-end="url(#arr-ink)"/>'
    )
    out.append(
        f'  <line x1="868" y1="398" x2="924" y2="398" stroke="{theme.cyan}" '
        f'stroke-width="1.8" marker-end="url(#arr-cyan)"/>'
    )
    out.append(
        _t(
            896,
            214,
            "record",
            family="Plate Mono",
            size=9.5,
            fill=theme.muted,
            anchor="middle",
            max_width=52,
        )
    )
    out.append(
        _t(
            896,
            386,
            "replay",
            family="Plate Mono",
            size=9.5,
            fill=theme.cyan,
            anchor="middle",
            max_width=52,
        )
    )

    # Column 3 Top: Live Upstream (optional record/proxy)
    out.append(
        f'  <rect x="928" y="148" width="224" height="152" rx="4" '
        f'fill="{theme.panel}" stroke="{theme.rule}" stroke-width="1.2" stroke-dasharray="4 3"/>'
    )
    out.append(
        _t(
            944,
            174,
            "03A / RECORD MODE",
            family="Plate Mono",
            size=10.5,
            weight=600,
            fill=theme.muted,
            max_width=192,
            letter_spacing=0.6,
        )
    )
    out.append(
        _t(
            944,
            200,
            "Upstream MCP Server",
            family="Inter Tight",
            size=15.5,
            weight=600,
            fill=theme.ink,
            max_width=192,
        )
    )
    out.append(
        _t(
            944,
            226,
            "Captures real tool schemas",
            family="Inter Tight",
            size=12,
            fill=theme.muted,
            max_width=192,
        )
    )
    out.append(
        _t(
            944,
            246,
            "once via stdio or loopback",
            family="Inter Tight",
            size=12,
            fill=theme.muted,
            max_width=192,
        )
    )
    out.append(
        _t(
            944,
            274,
            "No shell · secrets redacted",
            family="Plate Mono",
            size=9.2,
            fill=theme.muted,
            max_width=196,
        )
    )

    # Column 3 Bottom: Offline Verification Proof Artifacts
    out.append(
        f'  <rect x="928" y="324" width="224" height="156" rx="4" '
        f'fill="{theme.panel}" stroke="{theme.cyan}" stroke-width="1.3"/>'
    )
    out.append(
        _t(
            944,
            350,
            "03B / OFFLINE RUN ($0)",
            family="Plate Mono",
            size=10.5,
            weight=600,
            fill=theme.cyan,
            max_width=192,
            letter_spacing=0.6,
        )
    )
    out.append(
        _t(
            944,
            376,
            "Deterministic Proof",
            family="Inter Tight",
            size=15.5,
            weight=600,
            fill=theme.ink,
            max_width=192,
        )
    )
    out.append(
        _t(
            944,
            402,
            "500 seeded chaos scenarios",
            family="Inter Tight",
            size=12,
            fill=theme.ink,
            max_width=192,
        )
    )
    out.append(
        _t(
            944,
            422,
            "0 outbound API calls",
            family="Inter Tight",
            size=12,
            fill=theme.ink,
            max_width=192,
        )
    )
    out.append(
        _t(
            944,
            452,
            "SHA-256 locked JSON reports",
            family="Plate Mono",
            size=9.5,
            fill=theme.cyan,
            max_width=196,
        )
    )

    # Footer title block
    out.append(
        f'  <line x1="24" y1="536" x2="{w - 24}" y2="536" stroke="{theme.rule}" stroke-width="1"/>'
    )
    out.append(
        _t(
            48,
            568,
            "tool-chaos-sim · Minimal-dep Rust core (std::net, MSRV 1.85.0) + PyO3 Python SDK",
            family="Plate Mono",
            size=11,
            fill=theme.ink,
            max_width=690,
        )
    )
    out.append(
        _t(
            1152,
            568,
            "PRNG: SplitMix64 + Xoshiro256++ · Offline self-contained",
            family="Plate Mono",
            size=10.0,
            fill=theme.muted,
            anchor="end",
            max_width=440,
        )
    )

    out.append("</svg>\n")
    return "\n".join(out)


def render_chaos_suite_plate(
    theme: Theme,
    suite: dict[str, Any],
    *,
    release_label: str,
    cli_median_ms: float,
    py_custom_median_ms: float,
    cpu_label: str = "8-core x86_64 Linux",
) -> str:
    """Render the hero benchmark plate from measured 500-scenario suite JSON."""
    w, h = 1200, 800
    res = suite["resilient"]
    nai = suite["naive"]
    cov = suite["combined_coverage"]
    det_sha = str(suite["deterministic_sha256"])[:12]

    families = [
        ("rate_limit_storm", "429 Retry-After Storm"),
        ("truncated_json", "Truncated JSON Cuts"),
        ("page_token_shift", "Page-Token Shift / Cycle"),
        ("stale_etag", "412 Stale ETag OCC"),
        ("gateway_drop_idempotency", "504 Post-Exec Drop"),
        ("infinite_retry_trap", "502/503 Infinite Trap"),
        ("composite_gauntlet", "Composite Multi-Fault"),
    ]

    out: list[str] = [
        f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {w} {h}" '
        f'width="{w}" height="{h}" role="img" '
        f'aria-label="Measured 500-scenario retry amplification and step-transition coverage">',
        embedded_font_license_metadata(),
        embedded_font_style(),
        f'  <rect x="0" y="0" width="{w}" height="{h}" fill="{theme.bg}"/>',
        f'  <rect x="24" y="24" width="{w - 48}" height="{h - 48}" fill="none" '
        f'stroke="{theme.rule}" stroke-width="1"/>',
    ]

    # Header
    out.append(
        _t(
            48,
            66,
            "500-Scenario Retry Amplification & Step-Transition Coverage",
            family="Instrument Serif",
            size=30,
            fill=theme.ink,
            max_width=780,
        )
    )
    out.append(
        _t(
            48,
            92,
            f"Measured offline comparison (n={suite['scenario_count']} seeded scenarios/runtime, "
            f"seed={suite['seed']}) · spread shows p50 marker and p50–p95/max bar",
            family="Inter Tight",
            size=13,
            fill=theme.muted,
            max_width=880,
        )
    )
    out.append(
        _t(
            1152,
            60,
            f"CLI MEDIAN {cli_median_ms:.1f} ms · PY {py_custom_median_ms:.1f} ms",
            family="Plate Mono",
            size=11,
            weight=600,
            fill=theme.cyan,
            anchor="end",
            max_width=320,
            letter_spacing=0.4,
        )
    )
    out.append(
        _t(
            1152,
            82,
            f"{release_label} · REPORT {det_sha} · GPU: NOT MEASURED",
            family="Plate Mono",
            size=10,
            fill=theme.muted,
            anchor="end",
            max_width=380,
            letter_spacing=0.3,
        )
    )
    out.append(
        f'  <line x1="24" y1="108" x2="{w - 24}" y2="108" stroke="{theme.rule}" stroke-width="1"/>'
    )

    # Legend strip (top of hero chart)
    out.append(
        _t(
            48,
            136,
            "HERO METRIC: RETRY AMPLIFICATION (TOTAL TOOL ATTEMPTS / BASELINE HEALTHY CALLS)",
            family="Plate Mono",
            size=10.5,
            weight=600,
            fill=theme.ink,
            max_width=640,
            letter_spacing=0.5,
        )
    )
    # Legend items on right
    out.append(f'  <rect x="738" y="125" width="12" height="12" rx="2" fill="{theme.cyan}"/>')
    out.append(
        _t(
            758,
            135,
            "Resilient (p50–max)",
            family="Inter Tight",
            size=11.5,
            weight=600,
            fill=theme.ink,
            max_width=145,
        )
    )
    out.append(f'  <rect x="908" y="125" width="12" height="12" rx="2" fill="{theme.vermilion}"/>')
    out.append(
        _t(
            928,
            135,
            "Naive (p50–max)",
            family="Inter Tight",
            size=11.5,
            weight=600,
            fill=theme.ink,
            max_width=128,
        )
    )
    out.append(
        f'  <line x1="1056" y1="131" x2="1076" y2="131" stroke="{theme.vermilion}" '
        f'stroke-width="1.4" stroke-dasharray="3 2"/>'
    )
    out.append(
        _t(
            1082,
            135,
            "6.0x cap",
            family="Plate Mono",
            size=10.5,
            fill=theme.vermilion_text,
            max_width=72,
        )
    )

    # Zero-based Hero Horizontal Spread Bar Chart (0x .. 24x)
    chart_x0 = 264.0
    chart_x1 = 912.0
    chart_w = chart_x1 - chart_x0
    axis_max = 24.0
    chart_y0 = 174.0
    row_h = 46.0
    chart_y1 = chart_y0 + len(families) * row_h

    def x_for(val: float) -> float:
        clamped = max(0.0, min(val, axis_max))
        return chart_x0 + (clamped / axis_max) * chart_w

    # Vertical gridlines starting strictly at 0x
    for tick in [0, 4, 8, 12, 16, 20, 24]:
        tx = x_for(float(tick))
        stroke_w = "1.2" if tick == 0 else "0.7"
        stroke_c = theme.rule if tick == 0 else theme.grid
        out.append(
            f'  <line x1="{tx:.1f}" y1="{chart_y0:.1f}" x2="{tx:.1f}" y2="{chart_y1 + 6:.1f}" '
            f'stroke="{stroke_c}" stroke-width="{stroke_w}"/>'
        )
        out.append(
            _t(
                tx,
                chart_y1 + 22,
                f"{tick}x",
                family="Plate Mono",
                size=10,
                fill=theme.muted,
                anchor="middle",
                max_width=40,
            )
        )

    # Invariant ceiling dashed line at 6.0x
    cap_x = x_for(6.0)
    out.append(
        f'  <line x1="{cap_x:.1f}" y1="{chart_y0 - 4:.1f}" '
        f'x2="{cap_x:.1f}" y2="{chart_y1 + 4:.1f}" '
        f'stroke="{theme.vermilion}" stroke-width="1.3" stroke-dasharray="4 3"/>'
    )

    # Column headers for tabular right-side readout
    out.append(
        _t(
            932,
            chart_y0 - 8,
            "RESILIENT p50 / max",
            family="Plate Mono",
            size=9.5,
            weight=600,
            fill=theme.cyan,
            max_width=136,
        )
    )
    out.append(
        _t(
            1152,
            chart_y0 - 8,
            "NAIVE p50 / max",
            family="Plate Mono",
            size=9.5,
            weight=600,
            fill=theme.vermilion_text,
            anchor="end",
            max_width=120,
        )
    )

    for idx, (fam_key, fam_label) in enumerate(families):
        ry = chart_y0 + idx * row_h
        if idx % 2 == 0:
            out.append(
                f'  <rect x="48" y="{ry + 2:.1f}" width="1104" height="{row_h - 4:.1f}" '
                f'rx="2" fill="{theme.panel}" opacity="0.55"/>'
            )

        r_fam = res["by_family"][fam_key]
        n_fam = nai["by_family"][fam_key]
        r_amp = r_fam["retry_amplification"]
        n_amp = n_fam["retry_amplification"]

        # Row title + scenario count
        out.append(
            _t(
                58,
                ry + 21,
                fam_label,
                family="Inter Tight",
                size=12.5,
                weight=600,
                fill=theme.ink,
                max_width=198,
            )
        )
        out.append(
            _t(
                58,
                ry + 36,
                f"n={r_fam['total']} · naive fail {n_fam['failed']}/{n_fam['total']}",
                family="Plate Mono",
                size=9.5,
                fill=theme.muted,
                max_width=198,
            )
        )

        # Resilient bar (top sub-row: 0 -> p95/max + solid 0->p50)
        y_res = ry + 11.0
        w_res_max = max(2.0, x_for(r_amp["max"]) - chart_x0)
        w_res_p50 = max(2.0, x_for(r_amp["p50"]) - chart_x0)
        out.append(
            f'  <rect x="{chart_x0:.1f}" y="{y_res:.1f}" width="{w_res_max:.1f}" height="10" '
            f'rx="1.5" fill="{theme.cyan_soft}" stroke="{theme.cyan}" stroke-width="0.9"/>'
        )
        out.append(
            f'  <rect x="{chart_x0:.1f}" y="{y_res:.1f}" width="{w_res_p50:.1f}" height="10" '
            f'rx="1.5" fill="{theme.cyan}"/>'
        )

        # Naive bar (bottom sub-row: 0 -> max soft + 0 -> p50 solid)
        y_nai = ry + 25.0
        w_nai_max = max(2.0, x_for(n_amp["max"]) - chart_x0)
        w_nai_p50 = max(2.0, x_for(n_amp["p50"]) - chart_x0)
        out.append(
            f'  <rect x="{chart_x0:.1f}" y="{y_nai:.1f}" width="{w_nai_max:.1f}" height="10" '
            f'rx="1.5" fill="{theme.vermilion_soft}" '
            f'stroke="{theme.vermilion}" stroke-width="0.9"/>'
        )
        out.append(
            f'  <rect x="{chart_x0:.1f}" y="{y_nai:.1f}" width="{w_nai_p50:.1f}" height="10" '
            f'rx="1.5" fill="{theme.vermilion}"/>'
        )

        # Exact tabular readouts
        out.append(
            _t(
                932,
                ry + 28,
                f"{r_amp['p50']:.2f}x / {r_amp['max']:.2f}x",
                family="Plate Mono",
                size=10.5,
                weight=600,
                fill=theme.cyan,
                max_width=116,
            )
        )
        out.append(
            _t(
                1152,
                ry + 28,
                f"{n_amp['p50']:.2f}x / {n_amp['max']:.2f}x",
                family="Plate Mono",
                size=10.5,
                weight=600,
                fill=theme.vermilion_text,
                anchor="end",
                max_width=116,
            )
        )

    # Divider below hero chart
    strip_y = 532.0
    out.append(
        f'  <line x1="24" y1="{strip_y:.1f}" x2="{w - 24}" y2="{strip_y:.1f}" '
        f'stroke="{theme.rule}" stroke-width="1"/>'
    )

    # Lower instrumentation row: Invariant Ledger | Token Waste | Transition Coverage
    card_y = 548.0
    card_h = 164.0
    card_specs = [
        (48.0, 352.0, "INVARIANT & SIDE-EFFECT LEDGER"),
        (424.0, 352.0, "WASTED TOKEN OVERHEAD (500 RUNS)"),
        (800.0, 352.0, "STEP-TRANSITION COVERAGE MATRIX"),
    ]
    for cx, cw, ctitle in card_specs:
        out.append(
            f'  <rect x="{cx:.1f}" y="{card_y:.1f}" width="{cw:.1f}" height="{card_h:.1f}" '
            f'rx="4" fill="{theme.panel}" stroke="{theme.rule}" stroke-width="1"/>'
        )
        out.append(
            _t(
                cx + 16,
                card_y + 24,
                ctitle,
                family="Plate Mono",
                size=10,
                weight=600,
                fill=theme.muted,
                max_width=cw - 32,
                letter_spacing=0.5,
            )
        )

    # Card 1: Invariant Ledger
    res_pass_txt = (
        f"Resilient: {res['passed_scenarios']}/{res['total_scenarios']} "
        f"passed ({res['pass_rate_pct']:.1f}%)"
    )
    out.append(
        _t(
            64,
            card_y + 56,
            res_pass_txt,
            family="Inter Tight",
            size=14,
            weight=600,
            fill=theme.cyan,
            max_width=320,
        )
    )
    out.append(
        _t(
            64,
            card_y + 78,
            f"0 dup writes · 0 Retry-After viol · p95 {res['retry_amplification']['p95']:.2f}x",
            family="Plate Mono",
            size=10,
            fill=theme.ink,
            max_width=322,
        )
    )
    out.append(
        f'  <line x1="64" y1="{card_y + 92:.1f}" x2="384" y2="{card_y + 92:.1f}" '
        f'stroke="{theme.grid}" stroke-width="1"/>'
    )
    nai_pass_txt = (
        f"Naive: {nai['passed_scenarios']}/{nai['total_scenarios']} "
        f"passed ({nai['pass_rate_pct']:.1f}%)"
    )
    out.append(
        _t(
            64,
            card_y + 118,
            nai_pass_txt,
            family="Inter Tight",
            size=14,
            weight=600,
            fill=theme.vermilion_text,
            max_width=320,
        )
    )
    out.append(
        _t(
            64,
            card_y + 140,
            f"{nai['duplicate_side_effects']} dup writes · "
            f"{nai['retry_after_violations']:,} Retry-After viol · "
            f"p95 {nai['retry_amplification']['p95']:.1f}x",
            family="Plate Mono",
            size=9.5,
            fill=theme.ink,
            max_width=324,
        )
    )

    # Card 2: Token Waste Overhead (zero-based proportional bars)
    bar_x = 440.0
    bar_w = 320.0
    res_waste_pct = float(res["wasted_token_ratio_pct"])
    nai_waste_pct = float(nai["wasted_token_ratio_pct"])

    res_waste_txt = (
        f"Resilient: {res['wasted_tokens']:,} / {res['total_tokens']:,} "
        f"wasted ({res_waste_pct:.1f}%)"
    )
    out.append(
        _t(
            bar_x,
            card_y + 52,
            res_waste_txt,
            family="Plate Mono",
            size=10,
            fill=theme.ink,
            max_width=322,
        )
    )
    out.append(
        f'  <rect x="{bar_x:.1f}" y="{card_y + 62:.1f}" width="{bar_w:.1f}" height="14" '
        f'rx="2" fill="{theme.bg}" stroke="{theme.rule}" stroke-width="0.9"/>'
    )
    out.append(
        f'  <rect x="{bar_x:.1f}" y="{card_y + 62:.1f}" '
        f'width="{bar_w * (res_waste_pct / 100.0):.1f}" height="14" rx="2" fill="{theme.cyan}"/>'
    )

    nai_waste_txt = (
        f"Naive: {nai['wasted_tokens']:,} / {nai['total_tokens']:,} "
        f"wasted ({nai_waste_pct:.1f}%)"
    )
    out.append(
        _t(
            bar_x,
            card_y + 106,
            nai_waste_txt,
            family="Plate Mono",
            size=10,
            fill=theme.ink,
            max_width=322,
        )
    )
    out.append(
        f'  <rect x="{bar_x:.1f}" y="{card_y + 116:.1f}" width="{bar_w:.1f}" height="14" '
        f'rx="2" fill="{theme.bg}" stroke="{theme.rule}" stroke-width="0.9"/>'
    )
    nai_bar_w = bar_w * (nai_waste_pct / 100.0)
    out.append(
        f'  <rect x="{bar_x:.1f}" y="{card_y + 116:.1f}" '
        f'width="{nai_bar_w:.1f}" height="14" rx="2" fill="{theme.vermilion}"/>'
    )
    saved_tokens = max(0, int(nai["wasted_tokens"]) - int(res["wasted_tokens"]))
    out.append(
        _t(
            bar_x,
            card_y + 150,
            f"Saved: {saved_tokens:,} wasted tokens across 500 runs",
            family="Inter Tight",
            size=11.0,
            weight=600,
            fill=theme.cyan,
            max_width=322,
        )
    )

    # Card 3: Canonical Step-Transition Coverage Matrix (18 cells: 6 cols x 3 rows)
    cov_txt = (
        f"{cov['covered_count']} / {cov['reachable_count']} "
        f"canonical transitions ({cov['coverage_pct']:.1f}%)"
    )
    out.append(
        _t(
            816,
            card_y + 54,
            cov_txt,
            family="Inter Tight",
            size=14,
            weight=600,
            fill=theme.cyan,
            max_width=320,
        )
    )
    canonical_keys = list(cov["canonical_keys"])
    if len(canonical_keys) != int(cov["reachable_count"]) or len(canonical_keys) != 18:
        raise ValueError(f"expected 18 canonical transition keys, got {len(canonical_keys)}")
    cell_w = 48.0
    cell_h = 22.0
    gap = 6.0
    for i, key_name in enumerate(canonical_keys):
        col = i % 6
        row = i // 6
        gx = 816.0 + col * (cell_w + gap)
        gy = card_y + 68.0 + row * (cell_h + gap)
        cnt = int(cov["counts"].get(key_name, 0))
        is_viol = "invariant_violation" in key_name
        fill_c = (
            theme.vermilion_soft
            if is_viol
            else (theme.cyan_soft if cnt > 0 else theme.bg)
        )
        stroke_c = theme.vermilion if is_viol else (theme.cyan if cnt > 0 else theme.rule)
        txt_c = theme.vermilion_text if is_viol else theme.ink
        esc_key = html.escape(key_name, quote=True)
        cell_attrs = (
            f'data-coverage-cell="true" data-transition-key="{esc_key}" '
            f'data-transition-count="{cnt}"'
        )
        out.append(
            f'  <rect x="{gx:.1f}" y="{gy:.1f}" width="{cell_w:.1f}" height="{cell_h:.1f}" '
            f'rx="2" fill="{fill_c}" stroke="{stroke_c}" stroke-width="0.9" {cell_attrs}/>'
        )
        label_cnt = f"{cnt}" if cnt < 1000 else f"{cnt / 1000.0:.1f}k"
        out.append(
            _t(
                gx + cell_w / 2.0,
                gy + 15.0,
                label_cnt,
                family="Plate Mono",
                size=9.5,
                weight=600,
                fill=txt_c,
                anchor="middle",
                max_width=cell_w - 4,
                extra_attrs=cell_attrs,
            )
        )

    # Footer title block
    out.append(
        f'  <line x1="24" y1="730" x2="{w - 24}" y2="730" stroke="{theme.rule}" stroke-width="1"/>'
    )
    out.append(
        _t(
            48,
            758,
            "cmd: ./target/release/tool-chaos-sim suite "
            "--scenarios 500 --seed 20261223 --runtime compare",
            family="Plate Mono",
            size=10,
            fill=theme.ink,
            max_width=690,
        )
    )
    out.append(
        _t(
            1152,
            758,
            f"CPU: {cpu_label} · Offline $0 replay · GPU: not measured",
            family="Plate Mono",
            size=10,
            fill=theme.muted,
            anchor="end",
            max_width=440,
        )
    )

    out.append("</svg>\n")
    return "\n".join(out)


def main() -> int:
    ap = argparse.ArgumentParser(description="Render light & dark SVG plates.")
    ap.add_argument("--suite-json", type=Path, required=True, help="Measured suite JSON output")
    ap.add_argument(
        "--release-label",
        default="v0.1.0",
        help="Release version label stamped on plates (default: v0.1.0)",
    )
    ap.add_argument(
        "--bench-json",
        type=Path,
        help="Optional scripts/bench.py JSON artifact supplying measured median timings",
    )
    ap.add_argument("--cli-median-ms", type=float, help="Measured CLI compare median ms")
    ap.add_argument(
        "--py-custom-median-ms",
        type=float,
        help="Measured custom Python 500-scenario median ms",
    )
    ap.add_argument(
        "--cpu-label",
        default="8-core x86_64 Linux",
        help="Neutral host profile label for chaos-suite plate footer",
    )
    ap.add_argument("--out-dir", type=Path, default=REPO_ROOT / "assets")
    args = ap.parse_args()

    suite = json.loads(args.suite_json.read_text("utf-8"))
    bench: dict[str, Any] = {}
    if args.bench_json is not None:
        bench = json.loads(args.bench_json.read_text("utf-8"))

    if args.cli_median_ms is None and "cli_compare_ms" not in bench:
        ap.error("provide --bench-json or --cli-median-ms")
    if args.py_custom_median_ms is None and "py_custom_runtime_ms" not in bench:
        ap.error("provide --bench-json or --py-custom-median-ms")

    cli_median_ms = (
        args.cli_median_ms
        if args.cli_median_ms is not None
        else float(bench["cli_compare_ms"]["median_ms"])
    )
    py_custom_median_ms = (
        args.py_custom_median_ms
        if args.py_custom_median_ms is not None
        else float(bench["py_custom_runtime_ms"]["median_ms"])
    )

    args.out_dir.mkdir(parents=True, exist_ok=True)

    outputs = {
        "architecture-plate.svg": render_architecture_plate(LIGHT, args.release_label),
        "architecture-plate-dark.svg": render_architecture_plate(DARK, args.release_label),
        "chaos-suite-plate.svg": render_chaos_suite_plate(
            LIGHT,
            suite,
            release_label=args.release_label,
            cli_median_ms=cli_median_ms,
            py_custom_median_ms=py_custom_median_ms,
            cpu_label=args.cpu_label,
        ),
        "chaos-suite-plate-dark.svg": render_chaos_suite_plate(
            DARK,
            suite,
            release_label=args.release_label,
            cli_median_ms=cli_median_ms,
            py_custom_median_ms=py_custom_median_ms,
            cpu_label=args.cpu_label,
        ),
    }
    for name, content in outputs.items():
        (args.out_dir / name).write_text(content, encoding="utf-8")
        print(f"wrote {args.out_dir / name} ({len(content):,} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

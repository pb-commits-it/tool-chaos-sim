"""Verify embedded WOFF2 fonts, >=8% text headroom, viewBox bounds, and zero overlap in SVGs."""

from __future__ import annotations

import base64
import io
import re
import xml.etree.ElementTree as ET
from pathlib import Path

import pytest
from fontTools.ttLib import TTFont

REPO_ROOT = Path(__file__).resolve().parents[2]
REQUIRED_SVGS = [
    REPO_ROOT / "assets" / "architecture-plate.svg",
    REPO_ROOT / "assets" / "architecture-plate-dark.svg",
    REPO_ROOT / "assets" / "chaos-suite-plate.svg",
    REPO_ROOT / "assets" / "chaos-suite-plate-dark.svg",
]
REQUIRED_FAMILIES = {"Instrument Serif", "Inter Tight", "Plate Mono"}
MIN_HEADROOM = 0.08

FONT_FACE_RE = re.compile(
    r"@font-face\s*\{([^}]+)\}",
    re.DOTALL | re.IGNORECASE,
)
FAMILY_RE = re.compile(r"font-family:\s*['\"]([^'\"]+)['\"]", re.IGNORECASE)
WEIGHT_RE = re.compile(r"font-weight:\s*(\d+)", re.IGNORECASE)
WOFF2_DATA_RE = re.compile(r"data:font/woff2;base64,([A-Za-z0-9+/=\s]+)")
EXTERNAL_URL_RE = re.compile(
    r"(?:url\(\s*['\"]?(?:https?:)?//|href=['\"](?:https?:)?//|@import\s+)",
    re.IGNORECASE,
)


def parse_embedded_fonts(style_text: str) -> dict[tuple[str, int], TTFont]:
    """Decode every inline base64 WOFF2 `@font-face` directly from an SVG `<style>` element."""
    fonts: dict[tuple[str, int], TTFont] = {}
    for block in FONT_FACE_RE.findall(style_text):
        fam_m = FAMILY_RE.search(block)
        data_m = WOFF2_DATA_RE.search(block)
        if not fam_m or not data_m:
            continue
        family = fam_m.group(1).strip()
        w_m = WEIGHT_RE.search(block)
        weight = int(w_m.group(1)) if w_m else 400
        raw_b64 = re.sub(r"\s+", "", data_m.group(1))
        woff_bytes = base64.b64decode(raw_b64)
        tt = TTFont(io.BytesIO(woff_bytes))
        fonts[(family, weight)] = tt
    return fonts


def measure_text_px(
    font: TTFont,
    text: str,
    font_size: float,
    letter_spacing: float = 0.0,
) -> float:
    """Measure exact horizontal glyph advance width in SVG pixels using decoded WOFF2 metrics.

    Fails closed if any character lacks a glyph in the embedded WOFF2 cmap/hmtx tables.
    """
    upm = float(font["head"].unitsPerEm)
    cmap = font.getBestCmap() or {}
    hmtx = font["hmtx"].metrics
    total_units = 0.0
    for ch in text:
        gname = cmap.get(ord(ch))
        if not gname or gname not in hmtx:
            raise AssertionError(
                f"embedded WOFF2 missing glyph for character {ch!r} (U+{ord(ch):04X})"
            )
        total_units += float(hmtx[gname][0])
    width = (total_units / upm) * font_size
    if len(text) > 1 and letter_spacing != 0.0:
        width += letter_spacing * (len(text) - 1)
    return width


def _parse_px(val: str | None, default: float = 0.0) -> float:
    if not val:
        return default
    cleaned = val.strip().removesuffix("px")
    return float(cleaned)


def _select_font(
    fonts: dict[tuple[str, int], TTFont],
    raw_family: str,
    raw_weight: str | None,
) -> TTFont:
    primary = raw_family.split(",")[0].strip().strip("'\"")
    weight = 600 if (raw_weight in {"600", "700", "bold"}) else 400
    if (primary, weight) in fonts:
        return fonts[(primary, weight)]
    if (primary, 400) in fonts:
        return fonts[(primary, 400)]
    raise AssertionError(
        f"embedded WOFF2 missing for font-family={primary!r}, weight={weight}"
    )


def verify_svg_string(svg_text: str, label: str = "<inline>") -> list[tuple[str, float]]:
    """Validate XML, offline isolation, embedded WOFF2 fonts, >=8% headroom, and zero overlap."""
    assert not EXTERNAL_URL_RE.search(svg_text), f"{label}: external HTTP(S)/protocol-relative URL"

    root = ET.fromstring(svg_text)
    vb_raw = root.attrib.get("viewBox")
    assert vb_raw, f"{label}: missing viewBox"
    vb_x, vb_y, vb_w, vb_h = [float(p) for p in vb_raw.split()]

    ns = {"svg": "http://www.w3.org/2000/svg"}
    styles = [el.text or "" for el in root.findall(".//svg:style", ns)]
    if not styles:
        styles = [el.text or "" for el in root.findall(".//style")]
    fonts = parse_embedded_fonts("\n".join(styles))

    loaded_families = {fam for fam, _ in fonts}
    missing = REQUIRED_FAMILIES - loaded_families
    assert not missing, f"{label}: missing embedded WOFF2 families: {sorted(missing)}"

    text_nodes = root.findall(".//svg:text", ns) or root.findall(".//text")
    assert text_nodes, f"{label}: SVG has no <text> elements"

    boxes: list[tuple[float, float, float, float, str]] = []
    headrooms: list[tuple[str, float]] = []

    for node in text_nodes:
        content = "".join(node.itertext()).strip()
        if not content:
            continue
        fam = node.attrib.get("font-family", "Inter Tight")
        weight = node.attrib.get("font-weight", "400")
        size = _parse_px(node.attrib.get("font-size"), 12.0)
        spacing = _parse_px(node.attrib.get("letter-spacing"), 0.0)
        x = float(node.attrib.get("x", "0"))
        y = float(node.attrib.get("y", "0"))
        anchor = node.attrib.get("text-anchor", "start")
        max_w_raw = node.attrib.get("data-max-width")
        assert max_w_raw is not None, f"{label}: <text>{content!r}</text> missing data-max-width"
        max_w = float(max_w_raw)

        font = _select_font(fonts, fam, weight)
        measured = measure_text_px(font, content, size, spacing)
        headroom = (max_w - measured) / max_w
        assert headroom >= MIN_HEADROOM, (
            f"{label}: text {content!r} headroom {headroom:.3%} < {MIN_HEADROOM:.0%} "
            f"(measured={measured:.1f}px, max={max_w:.1f}px)"
        )
        headrooms.append((content, headroom))

        if anchor == "middle":
            x0, x1 = x - measured / 2.0, x + measured / 2.0
        elif anchor == "end":
            x0, x1 = x - measured, x
        else:
            x0, x1 = x, x + measured
        y0, y1 = y - size * 0.78, y + size * 0.22

        assert x0 >= vb_x - 0.5 and x1 <= vb_x + vb_w + 0.5, (
            f"{label}: text {content!r} horizontal overflow [{x0:.1f}, {x1:.1f}] "
            f"outside viewBox [{vb_x}, {vb_x + vb_w}]"
        )
        assert y0 >= vb_y - 0.5 and y1 <= vb_y + vb_h + 0.5, (
            f"{label}: text {content!r} vertical overflow [{y0:.1f}, {y1:.1f}] "
            f"outside viewBox [{vb_y}, {vb_y + vb_h}]"
        )
        boxes.append((x0, y0, x1, y1, content))

    for i in range(len(boxes)):
        ax0, ay0, ax1, ay1, atxt = boxes[i]
        for j in range(i + 1, len(boxes)):
            bx0, by0, bx1, by1, btxt = boxes[j]
            overlap_x = min(ax1, bx1) - max(ax0, bx0)
            overlap_y = min(ay1, by1) - max(ay0, by0)
            assert not (overlap_x > 1.0 and overlap_y > 1.0), (
                f"{label}: overlapping <text> elements {atxt!r} and {btxt!r} "
                f"(dx={overlap_x:.1f}px, dy={overlap_y:.1f}px)"
            )

    return headrooms


@pytest.mark.parametrize("svg_path", REQUIRED_SVGS, ids=[p.name for p in REQUIRED_SVGS])
def test_svg_plate_embedded_woff2_and_headroom(svg_path: Path) -> None:
    assert svg_path.is_file(), f"missing required SVG plate: {svg_path}"
    headrooms = verify_svg_string(svg_path.read_text("utf-8"), label=svg_path.name)
    assert len(headrooms) >= 10


def test_cramped_synthetic_svg_fails_headroom_gate() -> None:
    """Self-test ensuring the headroom checker rejects <8% headroom text."""
    font_dir = REPO_ROOT / "assets" / "fonts"
    b_serif = base64.b64encode(
        (font_dir / "instrument-serif-latin-400-normal.woff2").read_bytes()
    ).decode("ascii")
    b_sans = base64.b64encode(
        (font_dir / "inter-tight-latin-400-normal.woff2").read_bytes()
    ).decode("ascii")
    b_mono = base64.b64encode(
        (font_dir / "plate-mono-latin-400-normal.woff2").read_bytes()
    ).decode("ascii")
    cramped = f"""<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 400 100">
  <style>
    @font-face {{ font-family: 'Instrument Serif'; font-weight: 400;
      src: url(data:font/woff2;base64,{b_serif}) format('woff2'); }}
    @font-face {{ font-family: 'Inter Tight'; font-weight: 400;
      src: url(data:font/woff2;base64,{b_sans}) format('woff2'); }}
    @font-face {{ font-family: 'Plate Mono'; font-weight: 400;
      src: url(data:font/woff2;base64,{b_mono}) format('woff2'); }}
  </style>
  <text x="10" y="50" font-family="Plate Mono" font-size="16" data-max-width="40">
    Way too wide for forty pixels
  </text>
</svg>"""
    with pytest.raises(AssertionError, match="headroom"):
        verify_svg_string(cramped, label="cramped-fixture")


def _extract_ofl_body() -> str:
    lic_path = REPO_ROOT / "assets" / "fonts" / "LICENSE-instrument-serif.txt"
    lines = lic_path.read_text("utf-8").splitlines()
    start = next(
        i for i, line in enumerate(lines) if "This Font Software is licensed under" in line
    )
    return "\n".join(lines[start:]).strip()


@pytest.mark.parametrize("svg_path", REQUIRED_SVGS, ids=[p.name for p in REQUIRED_SVGS])
def test_svg_ofl_notices_and_font_rfn_compliance(svg_path: Path) -> None:
    """Verify XML-safe <metadata id="font-license"> OFL notices and RFN-free WOFF2 name tables."""
    svg_text = svg_path.read_text("utf-8")

    # Reject any double-dash inside XML comments (fatal XML 1.0 parse error).
    for match in re.finditer(r"<!--(.*?)-->", svg_text, re.DOTALL):
        assert "--" not in match.group(1), f"{svg_path.name}: illegal '--' inside XML comment"

    root = ET.fromstring(svg_text)
    ns = {"svg": "http://www.w3.org/2000/svg"}
    meta = root.find("svg:metadata[@id='font-license']", ns)
    if meta is None:
        meta = root.find("metadata[@id='font-license']")
    assert meta is not None, f"{svg_path.name}: missing <metadata id='font-license'> element"
    meta_text = "".join(meta.itertext())
    for required_snippet in (
        "Copyright 2022 The Instrument Serif Project Authors",
        "Copyright 2022 The Inter Project Authors",
        "Copyright 2017 IBM Corp.",
        "SIL OPEN FONT LICENSE Version 1.1",
        _extract_ofl_body(),
    ):
        assert required_snippet in meta_text, (
            f"{svg_path.name}: <metadata id='font-license'> missing required notice snippet"
        )

    styles = [el.text or "" for el in root.findall(".//svg:style", ns)]
    if not styles:
        styles = [el.text or "" for el in root.findall(".//style")]
    fonts = parse_embedded_fonts("\n".join(styles))
    families = {fam for fam, _ in fonts}
    assert "Plate Mono" in families, f"{svg_path.name}: missing renamed 'Plate Mono' family"
    assert "IBM Plex Mono" not in families, f"{svg_path.name}: legacy RFN family still embedded"

    for (family, weight), tt in fonts.items():
        name_map: dict[int, list[str]] = {}
        for rec in tt["name"].names:
            val = rec.toUnicode()
            assert "plex" not in val.lower(), (
                f"{svg_path.name}: embedded font ({family!r}, {weight}) nameID={rec.nameID} "
                f"retains Reserved Font Name fragment: {val!r}"
            )
            name_map.setdefault(rec.nameID, []).append(val)
        if family == "Plate Mono":
            assert any("IBM Corp." in v for v in name_map.get(0, [])), (
                f"{svg_path.name}: Plate Mono ({weight}) missing IBM copyright in nameID 0"
            )
            assert any("scripts.sil.org/OFL" in v for v in name_map.get(14, [])), (
                f"{svg_path.name}: Plate Mono ({weight}) missing OFL URL in nameID 14"
            )
            assert "Plate Mono" in name_map.get(16, []), (
                f"{svg_path.name}: Plate Mono ({weight}) missing 'Plate Mono' in nameID 16"
            )
            assert any(v.startswith("PlateMono-") for v in name_map.get(6, [])), (
                f"{svg_path.name}: Plate Mono ({weight}) missing PlateMono-* PostScript name"
            )


@pytest.mark.parametrize(
    ("svg_name", "expected_colors"),
    [
        (
            "chaos-suite-plate.svg",
            {
                "viol_fill": "#F1CFC7",
                "viol_stroke": "#D8432A",
                "viol_text": "#A82D18",
                "ok_fill": "#C7D2F0",
                "ok_stroke": "#1F3FA8",
                "ok_text": "#1B1B22",
            },
        ),
        (
            "chaos-suite-plate-dark.svg",
            {
                "viol_fill": "#4D2426",
                "viol_stroke": "#EE5C40",
                "viol_text": "#FF7E66",
                "ok_fill": "#1B3A70",
                "ok_stroke": "#74A9FF",
                "ok_text": "#E9E6DD",
            },
        ),
    ],
)
def test_chaos_suite_svg_coverage_cells_match_canonical_matrix(
    svg_name: str,
    expected_colors: dict[str, str],
) -> None:
    """Verify all 18 chaos-suite coverage cells match live canonical transition catalog & counts."""
    import tool_chaos_sim as tcs

    report = tcs.run_suite(500, seed=20261223, runtime="compare", omit_timing=True)
    cov = report["combined_coverage"]
    assert "canonical_keys" in cov, "combined_coverage missing canonical_keys list"
    canonical_keys = list(cov["canonical_keys"])
    assert len(canonical_keys) == 18 == int(cov["reachable_count"])

    svg_path = REPO_ROOT / "assets" / svg_name
    root = ET.fromstring(svg_path.read_text("utf-8"))
    ns = {"svg": "http://www.w3.org/2000/svg"}

    rects = [
        el
        for el in (root.findall(".//svg:rect", ns) or root.findall(".//rect"))
        if el.attrib.get("data-coverage-cell") == "true"
    ]
    texts = [
        el
        for el in (root.findall(".//svg:text", ns) or root.findall(".//text"))
        if el.attrib.get("data-coverage-cell") == "true"
    ]
    assert len(rects) == 18, f"{svg_name}: expected 18 coverage cell <rect>s, got {len(rects)}"
    assert len(texts) == 18, f"{svg_name}: expected 18 coverage cell <text>s, got {len(texts)}"

    for idx, key in enumerate(canonical_keys):
        expected_cnt = int(cov["counts"].get(key, 0))
        expected_label = (
            f"{expected_cnt}" if expected_cnt < 1000 else f"{expected_cnt / 1000.0:.1f}k"
        )
        rect = rects[idx]
        text_el = texts[idx]

        assert rect.attrib.get("data-transition-key") == key, (
            f"{svg_name} cell {idx}: rect key mismatch"
        )
        assert int(rect.attrib.get("data-transition-count", "-1")) == expected_cnt, (
            f"{svg_name} cell {idx}: rect count mismatch"
        )
        assert text_el.attrib.get("data-transition-key") == key, (
            f"{svg_name} cell {idx}: text key mismatch"
        )
        assert int(text_el.attrib.get("data-transition-count", "-1")) == expected_cnt, (
            f"{svg_name} cell {idx}: text count mismatch"
        )
        assert "".join(text_el.itertext()).strip() == expected_label, (
            f"{svg_name} cell {idx}: label mismatch"
        )

        is_viol = "invariant_violation" in key
        if is_viol:
            assert rect.attrib.get("fill") == expected_colors["viol_fill"]
            assert rect.attrib.get("stroke") == expected_colors["viol_stroke"]
            assert text_el.attrib.get("fill") == expected_colors["viol_text"]
        else:
            assert rect.attrib.get("fill") == expected_colors["ok_fill"]
            assert rect.attrib.get("stroke") == expected_colors["ok_stroke"]
            assert text_el.attrib.get("fill") == expected_colors["ok_text"]

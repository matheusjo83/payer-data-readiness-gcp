"""Deterministic SVG charts for reports and articles. Standard library only.

Every chart carries a title, unit, source, period, context and limitations, both as visible
caption text and in <title>/<desc>. A missing value is drawn as a dashed placeholder with its
status (pending, not collected, ...), never as a zero-length bar. A chart with no data returns
None: charts of metrics that do not exist are never drawn. Output has no script and no external
reference; numbers use fixed formatting so the same input gives the same bytes.
"""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from pathlib import Path
from xml.sax.saxutils import escape

STYLE = json.loads((Path(__file__).resolve().parents[1] / "templates" / "style.json").read_text())


@dataclass
class Caption:
    title: str
    unit: str
    source: str
    period: str
    context: str = ""
    limitations: list[str] = field(default_factory=list)

    def lines(self) -> list[str]:
        out = [f"Unit: {self.unit}. Source: {self.source}. Period: {self.period}."]
        if self.context:
            out.append(f"Context: {self.context}")
        for lim in self.limitations:
            out.append(f"Limitation: {lim}")
        return out


def _layout(labels: list[str]) -> dict:
    """Chart geometry with a left margin wide enough for the longest label (about 6.8 px per
    character at 12 px), capped; the chart grows wider instead of clipping labels."""
    c = dict(STYLE["chart"])
    need = int(max((len(x) for x in labels), default=0) * 6.8) + 20
    if need > c["margin_left"]:
        extra = min(need, 480) - c["margin_left"]
        c["margin_left"] += extra
        c["width"] += extra
    return c


def _fit(label: str, c: dict) -> str:
    n = max(int((c["margin_left"] - 20) / 6.8), 8)
    return label if len(label) <= n else label[: n - 1] + "\u2026"


def _f(x: float) -> str:
    return f"{x:.1f}".rstrip("0").rstrip(".") if abs(x - round(x)) > 1e-9 else str(int(round(x)))


def _fmt(v: float) -> str:
    if v == 0:
        return "0"
    if abs(v) >= 100:
        return f"{v:,.0f}"
    if abs(v) >= 1:
        return f"{v:.2f}".rstrip("0").rstrip(".")
    return f"{v:.4g}"


def _svg(width: int, height: int, cap: Caption, body: list[str]) -> str:
    s = STYLE
    caption_y = height - 14 * (len(cap.lines())) - 6
    head = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{width}" height="{height}" viewBox="0 0 {width} {height}" '
            f'font-family="{escape(s["font_family"])}" font-size="{s["font_size"]}" role="img">',
            f"<title>{escape(cap.title)}</title>",
            f"<desc>{escape(' '.join(cap.lines()))}</desc>",
            f'<rect x="0" y="0" width="{width}" height="{height}" fill="{s["background"]}"/>',
            f'<text x="12" y="24" font-size="{s["title_size"]}" font-weight="bold" fill="{s["ink"]}">{escape(cap.title)}</text>']
    foot = [f'<text x="12" y="{caption_y + 14 * (i + 1)}" fill="{s["muted"]}" font-size="11">{escape(line)}</text>'
            for i, line in enumerate(cap.lines())]
    return "\n".join(head + body + foot + ["</svg>"]) + "\n"


def _legend(keys: list[str], palette: dict, y: float) -> list[str]:
    """One swatch per colour actually used, so colour is never the only carrier of meaning."""
    s, out, x = STYLE, [], 12.0
    for k in dict.fromkeys(keys):
        out.append(f'<rect x="{_f(x)}" y="{_f(y - 9)}" width="10" height="10" fill="{palette.get(k, s["accent"])}"/>')
        label = k.replace("_", " ")
        out.append(f'<text x="{_f(x + 14)}" y="{_f(y)}" fill="{s["muted"]}" font-size="10">{escape(label)}</text>')
        x += 14 + 6.2 * len(label) + 16
    return out


def bar_chart(rows: list[tuple[str, float | None, str]], cap: Caption, colors: dict | None = None) -> str | None:
    """rows: (label, value or None, status-or-outcome key for the colour)."""
    if not rows:
        return None
    s, c = STYLE, _layout([r[0] for r in rows])
    palette = {**s["status_colors"], **s["outcome_colors"], **(colors or {})}
    w = c["width"]
    plot_w = w - c["margin_left"] - c["margin_right"]
    known = [v for _, v, _ in rows if v is not None]
    vmax = max(known) if known and max(known) > 0 else 1.0
    h = c["margin_top"] + len(rows) * (c["bar_height"] + c["gap"]) + 14 * (len(cap.lines()) + 1) + 38
    body = _legend([k for _, v, k in rows if v is not None], palette,
                   c["margin_top"] + len(rows) * (c["bar_height"] + c["gap"]) + 10)
    for i, (label, v, key) in enumerate(rows):
        y = c["margin_top"] + i * (c["bar_height"] + c["gap"])
        body.append(f'<text x="{c["margin_left"] - 8}" y="{y + c["bar_height"] - 5}" text-anchor="end" fill="{s["ink"]}">{escape(_fit(label, c))}</text>')
        if v is None:
            body.append(f'<rect x="{c["margin_left"]}" y="{y}" width="{_f(plot_w * 0.25)}" height="{c["bar_height"]}" fill="none" '
                        f'stroke="{s["muted"]}" stroke-dasharray="4 3"/>')
            body.append(f'<text x="{c["margin_left"] + 6}" y="{y + c["bar_height"] - 5}" fill="{s["muted"]}" font-style="italic">'
                        f'{escape(key.replace("_", " "))}</text>')
        else:
            bw = max(plot_w * v / vmax, 1.0)
            body.append(f'<rect x="{c["margin_left"]}" y="{y}" width="{_f(bw)}" height="{c["bar_height"]}" fill="{palette.get(key, s["accent"])}"/>')
            body.append(f'<text x="{_f(c["margin_left"] + bw + 6)}" y="{y + c["bar_height"] - 5}" fill="{s["ink"]}">'
                        f'{escape(_fmt(v))} {escape(cap.unit)}</text>')
    return _svg(w, int(h), cap, body)


def line_chart(samples: list[tuple[float, float]], cap: Caption, x_label: str = "time (s)", status: str = "observed") -> str | None:
    pts = [(float(t), float(v)) for t, v in samples if v is not None]
    if len(pts) < 2:
        return None
    s, c = STYLE, STYLE["chart"]
    w, ph = c["width"], c["line_height"]
    left, top, right = 80, c["margin_top"], 30
    pw = w - left - right
    xmin, xmax = min(p[0] for p in pts), max(p[0] for p in pts)
    ymax = max(p[1] for p in pts) or 1.0
    xs = (xmax - xmin) or 1.0

    def X(t):
        return left + pw * (t - xmin) / xs

    def Y(v):
        return top + ph - ph * v / ymax

    h = top + ph + 40 + 14 * (len(cap.lines()) + 1)
    body = [f'<line x1="{left}" y1="{top + ph}" x2="{left + pw}" y2="{top + ph}" stroke="{s["grid"]}"/>',
            f'<line x1="{left}" y1="{top}" x2="{left}" y2="{top + ph}" stroke="{s["grid"]}"/>']
    for k in range(5):
        v = ymax * k / 4
        body.append(f'<text x="{left - 6}" y="{_f(Y(v) + 4)}" text-anchor="end" fill="{s["muted"]}" font-size="10">{escape(_fmt(v))}</text>')
        body.append(f'<line x1="{left}" y1="{_f(Y(v))}" x2="{left + pw}" y2="{_f(Y(v))}" stroke="{s["grid"]}" stroke-width="0.5"/>')
    for k in range(5):
        t = xmin + xs * k / 4
        body.append(f'<text x="{_f(X(t))}" y="{top + ph + 16}" text-anchor="middle" fill="{s["muted"]}" font-size="10">{escape(_fmt(t))}</text>')
    body.append(f'<text x="{left + pw / 2:.0f}" y="{top + ph + 32}" text-anchor="middle" fill="{s["muted"]}">{escape(x_label)}</text>')
    body.append(f'<text x="14" y="{top - 8}" fill="{s["muted"]}">{escape(cap.unit)}</text>')
    path = " ".join(f"{'M' if i == 0 else 'L'}{_f(X(t))},{_f(Y(v))}" for i, (t, v) in enumerate(pts))
    color = s["status_colors"].get(status, s["accent"])
    body.append(f'<path d="{path}" fill="none" stroke="{color}" stroke-width="2"/>')
    for t, v in pts:
        body.append(f'<circle cx="{_f(X(t))}" cy="{_f(Y(v))}" r="2.5" fill="{color}"/>')
    return _svg(w, int(h), cap, body)


def timeline(items: list[tuple[str, float, float | None, str]], cap: Caption) -> str | None:
    """items: (label, start offset s, end offset s or None for an instant, status)."""
    if not items:
        return None
    s, c = STYLE, _layout([i[0] for i in items])
    w = c["width"]
    left, right = c["margin_left"], 40
    pw = w - left - right
    tmax = max((e if e is not None else st) for _, st, e, _ in items) or 1.0
    h = c["margin_top"] + len(items) * (c["bar_height"] + c["gap"]) + 48 + 14 * (len(cap.lines()) + 1)
    body = _legend([i[3] for i in items], s["status_colors"], c["margin_top"] + len(items) * (c["bar_height"] + c["gap"]) + 44)
    for i, (label, st, en, status) in enumerate(items):
        y = c["margin_top"] + i * (c["bar_height"] + c["gap"])
        x0 = left + pw * st / tmax
        color = s["status_colors"].get(status, s["accent"])
        body.append(f'<text x="{left - 8}" y="{y + c["bar_height"] - 5}" text-anchor="end" fill="{s["ink"]}">{escape(_fit(label, c))}</text>')
        if en is None:
            body.append(f'<circle cx="{_f(x0)}" cy="{y + c["bar_height"] / 2:.0f}" r="5" fill="{color}"/>')
            body.append(f'<text x="{_f(x0 + 9)}" y="{y + c["bar_height"] - 5}" fill="{s["muted"]}" font-size="10">+{escape(_fmt(st / 60))} min</text>')
        else:
            bw = max(pw * (en - st) / tmax, 2.0)
            body.append(f'<rect x="{_f(x0)}" y="{y}" width="{_f(bw)}" height="{c["bar_height"]}" fill="{color}"/>')
            body.append(f'<text x="{_f(x0 + bw + 6)}" y="{y + c["bar_height"] - 5}" fill="{s["muted"]}" font-size="10">'
                        f'{escape(_fmt((en - st) / 60))} min</text>')
    ya = c["margin_top"] + len(items) * (c["bar_height"] + c["gap"]) + 12
    body.append(f'<line x1="{left}" y1="{ya}" x2="{left + pw}" y2="{ya}" stroke="{s["grid"]}"/>')
    for k in range(5):
        t = tmax * k / 4
        body.append(f'<text x="{_f(left + pw * k / 4)}" y="{ya + 14}" text-anchor="middle" fill="{s["muted"]}" font-size="10">+{escape(_fmt(t / 60))} min</text>')
    return _svg(w, int(h), cap, body)


def write(path: Path, svg: str | None) -> bool:
    if svg is None:
        return False
    Path(path).write_text(svg)
    return True

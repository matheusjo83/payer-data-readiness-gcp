"""Architecture diagrams from contract documents (ADR 0015 of the source repository).

One editorial structure for every provider (templates/diagram-layout.json):
- provider boundary, then region;
- persistent control plane;
- temporary campaign environment, with lanes for identity and security, orchestration,
  processing, persistence and observability;
- operational lifecycle.

Variants: planned, defined in IaC, provisioned, observed after cleanup. A resource appears in a
variant only when the evidence says it existed there (`phases[variant].value is True`).
Relations are drawn only when listed in the document with their evidence. Nothing is inferred.

Provider style packs (eef.providers.<cloud>.style.STYLE) set colours and name icon slots. Icons
are not embedded (source repository ADR 0015): the slot name is written in the node's <desc>.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from xml.sax.saxutils import escape

LAYOUT = json.loads((Path(__file__).resolve().parents[1] / "templates" / "diagram-layout.json").read_text())
BASE = json.loads((Path(__file__).resolve().parents[1] / "templates" / "style.json").read_text())
NEUTRAL_STYLE = {"provider_label": "Provider", "accent": "#3e4c59", "node_fill": "#f0f4f8", "node_stroke": "#3e4c59",
                 "boundary_stroke": "#3e4c59", "icons": {}, "icon_note": "no icon set"}


def _fit(text: str, size: float, width: float) -> str:
    """Shorten text to fit `width` px at `size` px (average glyph width 0.6 em, conservative);
    the full text stays in the node's <title> (tooltip and screen readers)."""
    cap = max(int(width / (size * 0.6)), 4)
    if len(text) <= cap:
        return text
    if "::" in text or "/" in text:  # keep the most specific part of a namespaced type
        tail = re.split(r"::|/", text)[-1]
        if len(tail) + 2 <= cap:
            return "\u2026" + text[-(cap - 1):] if len(text[-(cap - 1):]) >= len(tail) else "\u2026" + tail
    return text[:cap - 1] + "\u2026"


def _exists(r: dict, variant: str) -> bool | None:
    p = (r.get("phases") or {}).get(variant)
    if p is None:
        return None
    return p.get("value") is True


def render(doc: dict, variant: str, style: dict | None = None) -> str | None:
    if variant not in LAYOUT["variants"]:
        raise ValueError(f"unknown variant {variant}")
    st = {**NEUTRAL_STYLE, **(style or {})}
    res = doc.get("resources", [])
    states = [(_exists(r, variant), r) for r in res]
    if all(e is None for e, _ in states):
        return None  # no evidence about this variant at all
    shown = [r for e, r in states if e]
    lanes = LAYOUT["groups"][1]["lanes"]
    W, node_w, node_h = 1080, 180, 54
    lane_w = (W - 80) / len(lanes)
    by_layer: dict[str, list[dict]] = {}
    for r in shown:
        by_layer.setdefault(r.get("layer") or "processing", []).append(r)
    rows_campaign = max([len(by_layer.get(lane, [])) for lane in lanes] + [1])
    ctrl = by_layer.get("control_plane", [])
    life = by_layer.get("lifecycle", [])
    y_ctrl = 110
    h_ctrl = 40 + max(1, len(ctrl)) * 0 + node_h + 20
    y_camp = y_ctrl + h_ctrl + 20
    h_camp = 60 + rows_campaign * (node_h + 16) + 10
    y_life = y_camp + h_camp + 20
    h_life = 40 + node_h + 20
    H = y_life + h_life + 70
    region = (doc.get("provider", {}).get("region") or {}).get("value") or "region not recorded"
    title = f"{LAYOUT['variant_titles'][variant]}: {doc['experiment']['id']}"
    out = [f'<svg xmlns="http://www.w3.org/2000/svg" width="{W}" height="{H}" viewBox="0 0 {W} {H}" '
           f'font-family="{escape(BASE["font_family"])}" font-size="12" role="img">',
           f"<title>{escape(title)}</title>",
           f"<desc>{escape('Only resources and relations present in the evidence are drawn. Icons: ' + st['icon_note'])}</desc>",
           '<defs><marker id="arrow" viewBox="0 0 10 10" refX="10" refY="5" markerWidth="7" markerHeight="7" orient="auto">'
           f'<path d="M0,0 L10,5 L0,10 z" fill="{st["accent"]}"/></marker></defs>',
           f'<rect width="{W}" height="{H}" fill="#ffffff"/>',
           f'<text x="20" y="28" font-size="16" font-weight="bold" fill="{BASE["ink"]}">{escape(title)}</text>',
           f'<rect x="20" y="44" width="{W - 40}" height="{H - 100}" rx="8" fill="none" stroke="{st["boundary_stroke"]}" stroke-width="2"/>',
           f'<text x="32" y="64" font-weight="bold" fill="{st["accent"]}">{escape(st["provider_label"])} boundary</text>',
           f'<rect x="32" y="74" width="{W - 64}" height="{H - 138}" rx="6" fill="none" stroke="{st["boundary_stroke"]}" stroke-dasharray="6 4"/>',
           f'<text x="44" y="94" fill="{BASE["muted"]}">Region: {escape(str(region))}</text>']
    pos: dict[str, tuple[float, float]] = {}

    def node(r: dict, x: float, y: float):
        icon = st["icons"].get(r["category"], "")
        out.append(f'<g><desc>{escape("icon slot: " + icon if icon else "no icon slot")}</desc>'
                   f'<rect x="{x:.0f}" y="{y:.0f}" width="{node_w}" height="{node_h}" rx="6" fill="{st["node_fill"]}" stroke="{st["node_stroke"]}"/>'
                   f'<title>{escape(r["native_type"])}: {escape(r["id"])} ({escape(r["category"].replace("_", " "))})</title>'
                   f'<text x="{x + 8:.0f}" y="{y + 20:.0f}" font-weight="bold" fill="{BASE["ink"]}">{escape(_fit(r["native_type"], 12, node_w - 16))}</text>'
                   f'<text x="{x + 8:.0f}" y="{y + 38:.0f}" fill="{BASE["muted"]}" font-size="11">'
                   f'{escape(_fit(r["id"] + " (" + r["category"].replace("_", " ") + ")", 11, node_w - 16))}</text></g>')
        pos[r["id"]] = (x + node_w / 2, y + node_h / 2)

    def frame(y, h, label):
        out.append(f'<rect x="44" y="{y}" width="{W - 88}" height="{h}" rx="5" fill="none" stroke="{BASE["grid"]}"/>')
        out.append(f'<text x="56" y="{y + 18}" font-weight="bold" fill="{BASE["ink"]}">{escape(label)}</text>')

    frame(y_ctrl, h_ctrl, LAYOUT["groups"][0]["title"])
    for i, r in enumerate(ctrl):
        node(r, 60 + i * (node_w + 20), y_ctrl + 28)
    if not ctrl:
        out.append(f'<text x="60" y="{y_ctrl + 50}" fill="{BASE["muted"]}" font-style="italic">no control-plane resource in the evidence</text>')
    camp_containers = by_layer.get("campaign", [])
    for r in camp_containers:
        pos[r["id"]] = (W / 2, y_camp + 12)
    label = LAYOUT["groups"][1]["title"] + "".join(f" — {r['native_type']} {r['id']}" for r in camp_containers)
    frame(y_camp, h_camp, label)
    for j, lane in enumerate(lanes):
        lx = 50 + j * lane_w
        out.append(f'<text x="{lx + 8:.0f}" y="{y_camp + 40}" fill="{BASE["muted"]}" font-size="11">{escape(LAYOUT["lane_titles"][lane])}</text>')
        for i, r in enumerate(by_layer.get(lane, [])):
            node(r, lx + (lane_w - node_w) / 2, y_camp + 52 + i * (node_h + 16))
    if not any(by_layer.get(lane) for lane in lanes):
        out.append(f'<text x="60" y="{y_camp + 80}" fill="{BASE["muted"]}" font-style="italic">'
                   f'no campaign resource observed in this variant (source: inventory)</text>')
    frame(y_life, h_life, LAYOUT["groups"][2]["title"])
    for i, r in enumerate(life):
        node(r, 60 + i * (node_w + 20), y_life + 28)
    if not life:
        out.append(f'<text x="60" y="{y_life + 50}" fill="{BASE["muted"]}" font-style="italic">no lifecycle resource in the evidence</text>')
    for rel in doc.get("relations", []):
        if rel["from"] in pos and rel["to"] in pos:
            (x1, y1), (x2, y2) = pos[rel["from"]], pos[rel["to"]]
            out.append(f'<line x1="{x1:.0f}" y1="{y1:.0f}" x2="{x2:.0f}" y2="{y2:.0f}" stroke="{st["accent"]}" stroke-width="1.5" marker-end="url(#arrow)"/>')
            out.append(f'<text x="{(x1 + x2) / 2:.0f}" y="{(y1 + y2) / 2 - 6:.0f}" text-anchor="middle" fill="{st["accent"]}" font-size="10">{escape(rel["kind"])}</text>')
    out.append(f'<text x="20" y="{H - 30}" fill="{BASE["muted"]}" font-size="11">Drawn from the evidence only: '
               f'{len(shown)} resource(s) and {sum(1 for r in doc.get("relations", []) if r["from"] in pos and r["to"] in pos)} relation(s). '
               f'Source: {escape(doc["experiment"]["id"])} contract document.</text>')
    out.append(f'<text x="20" y="{H - 14}" fill="{BASE["muted"]}" font-size="11">Icons: {escape(st["icon_note"])}</text>')
    out.append("</svg>")
    return "\n".join(out) + "\n"

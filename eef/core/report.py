"""Offline report generator: HTML (self-contained), Markdown, JSON, CSV, SVG charts and
diagrams from one Common Evidence Contract document.

Sections: executive summary, experiment configuration, resource inventory, operational timeline,
performance metrics, functional validation, security findings, failure and recovery, cost
analysis, cleanup verification, limitations, evidence manifest.

Unavailable data is shown as unavailable, with its status and reason. A retrospective document
carries a banner. Output is deterministic: no generation time, sorted where order is not
meaningful, fixed number formatting. No script and no external reference in HTML or SVG.
"""

from __future__ import annotations

import csv
import datetime as dt
import io
import json
from pathlib import Path
from xml.sax.saxutils import escape

from eef.core import charts, diagram
from eef.core.sanitize import csv_cell

CSS = (Path(__file__).resolve().parents[1] / "templates" / "report.css").read_text()
SECTIONS = ("Executive summary", "Experiment configuration", "Resource inventory", "Operational timeline",
            "Performance metrics", "Functional validation", "Security findings", "Failure and recovery",
            "Cost analysis", "Cleanup verification", "Limitations", "Evidence manifest")


def fmt_value(v: dict | None) -> str:
    if not v:
        return "unavailable (not recorded)"
    unit = f" {v['unit']}" if v.get("unit") else ""
    note = f"; {v['note']}" if v.get("note") else ""
    if v["value"] is None:
        return f"unavailable ({v['status'].replace('_', ' ')}{note})"
    val = v["value"]
    if isinstance(val, float):
        val = f"{val:.4g}" if abs(val) < 1000 else f"{val:,.1f}"
    return f"{val}{unit} [{v['status']}]{note}"


def _metric_summary(m: dict) -> str:
    if m.get("summary"):
        return fmt_value(m["summary"])
    if not m.get("samples"):
        return f"unavailable ({m['status'].replace('_', ' ')})"
    return "see samples"


def _ts(s: str) -> dt.datetime:
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))


def _rows(doc: dict) -> dict[str, list[list[str]]]:
    t = {}
    t["configuration"] = [["key", "value"]] + [[i["key"], fmt_value(i["value"])] for i in doc.get("configuration", [])]
    t["resources"] = [["id", "category", "native type", "layer", "provisioned", "after cleanup"]] + [
        [r["id"], r["category"], r["native_type"], r.get("layer", ""), fmt_value(r["phases"].get("provisioned")),
         fmt_value(r["phases"].get("after_cleanup"))] for r in doc.get("resources", [])]
    t["checkpoints"] = [["checkpoint", "status", "started", "ended", "duration", "source", "errors", "limitations"]] + [
        [c["name"], c["status"], c.get("started_at", ""), c.get("ended_at", ""), fmt_value(c.get("duration")), c["source"],
         "; ".join(c.get("errors", [])), "; ".join(c.get("limitations", []))] for c in doc["lifecycle"]["checkpoints"]]
    t["tests"] = [["id", "title", "outcome", "status", "duration", "finding"]] + [
        [x["id"], x["title"], x["outcome"], x["status"], fmt_value(x.get("duration")), x.get("finding", "")] for x in doc.get("tests", [])]
    t["metrics"] = [["name", "unit", "status", "aggregation", "interval_s", "samples", "summary", "source", "context"]] + [
        [m["name"], m["unit"], m["status"], m.get("aggregation", ""), "" if m.get("interval_s") is None else str(m["interval_s"]),
         str(len(m.get("samples", []))), _metric_summary(m), m["source"], m.get("context", "")] for m in doc.get("metrics", [])]
    t["costs"] = [["kind", "service", "value", "currency", "period", "exchange rate", "source"]] + [
        [c["kind"], c.get("service", ""), fmt_value(c["value"]), c["currency"], c.get("period_note", ""),
         (f"{c['fx']['rate']} {c['fx']['pair']} ({c['fx']['status']}; {c['fx']['source']}, {c['fx']['date']})" if c.get("fx") else ""),
         c.get("source", "")] for c in doc["costs"]["entries"]]
    sec = doc.get("security") or {}
    t["security"] = [["kind", "id or key", "detail"]] + [["identity", i["key"], fmt_value(i["value"])] for i in sec.get("identities", [])] + [
        ["control", i["key"], fmt_value(i["value"])] for i in sec.get("controls", [])] + [
        ["finding", f["id"], f"{f['severity']} [{f['status']}] {f.get('component', '')} {f.get('note', '')}".strip()] for f in sec.get("findings", [])]
    t["failures"] = [["id", "description", "status", "recovery", "recovery time"]] + [
        [f["id"], f["description"], f["status"], f.get("recovery", ""), fmt_value(f.get("recovery_time"))] for f in doc.get("failures", [])]
    return t


def _html_table(rows: list[list[str]]) -> str:
    if len(rows) <= 1:
        return '<p class="unavailable">No data in the evidence.</p>'
    head = "".join(f"<th>{escape(h)}</th>" for h in rows[0])
    body = "".join("<tr>" + "".join(f"<td>{escape(str(c))}</td>" for c in r) + "</tr>" for r in rows[1:])
    return f"<table><thead><tr>{head}</tr></thead><tbody>{body}</tbody></table>"


def _md_table(rows: list[list[str]]) -> str:
    if len(rows) <= 1:
        return "_No data in the evidence._\n"

    def cell(c):
        return str(c).replace("|", "\\|").replace("\n", " ")
    lines = ["| " + " | ".join(cell(h) for h in rows[0]) + " |", "|" + "---|" * len(rows[0])]
    lines += ["| " + " | ".join(cell(c) for c in r) + " |" for r in rows[1:]]
    return "\n".join(lines) + "\n"


def build_charts(doc: dict, period: str) -> dict[str, str]:
    """name -> SVG, only for data that exists."""
    out: dict[str, str] = {}
    exp = doc["experiment"]["id"]
    src = f"{exp} contract document ({doc['experiment']['collection_mode']})"
    cps = [c for c in doc["lifecycle"]["checkpoints"] if c.get("started_at") and c.get("ended_at")]
    evs = doc["lifecycle"].get("events", [])
    if cps or evs:
        t0 = min([_ts(c["started_at"]) for c in cps] + [_ts(e["at"]) for e in evs])
        items = [(c["name"].replace("_", " "), (_ts(c["started_at"]) - t0).total_seconds(), (_ts(c["ended_at"]) - t0).total_seconds(), c["status"]) for c in cps]
        items += [(e["name"], (_ts(e["at"]) - t0).total_seconds(), None, e.get("status", "observed")) for e in evs]
        items.sort(key=lambda x: (x[1], x[0]))
        svg = charts.timeline(items, charts.Caption(f"{exp}: operational timeline", "minutes from the first recorded event", src, period,
                                                    "checkpoints (bars) and events (points)", ["times as recorded in the evidence"]))
        if svg:
            out["timeline"] = svg
        dur = [(c["name"].replace("_", " "), c["duration"]["value"] / 60 if c.get("duration", {}).get("value") is not None else None,
                c["status"]) for c in doc["lifecycle"]["checkpoints"] if c.get("duration")]
        if dur:
            out["durations"] = charts.bar_chart(dur, charts.Caption(f"{exp}: duration per stage", "min", src, period))
    if doc.get("tests"):
        counts: dict[str, int] = {}
        for x in doc["tests"]:
            counts[x["outcome"]] = counts.get(x["outcome"], 0) + 1
        order = ["passed", "observed", "partial", "failed", "error", "not_measured", "not_run"]
        rows = [(o.replace("_", " "), float(counts[o]), o) for o in order if o in counts]
        out["tests"] = charts.bar_chart(rows, charts.Caption(f"{exp}: test outcomes", "cases", src, period,
                                                             "outcomes as recorded; failed and not measured cases are not reclassified"))
    for m in doc.get("metrics", []):
        samples = [(float(s["t"]), s["value"]) for s in m.get("samples", []) if isinstance(s["t"], (int, float))]
        svg = charts.line_chart(samples, charts.Caption(f"{exp}: {m['name']}", m["unit"], m["source"], period, m.get("context", ""),
                                                        (["extrapolation: hypothesis"] if m.get("extrapolation") else [])),
                                status=m["status"])
        if svg:
            out[f"metric-{m['name'].replace('.', '-')}"] = svg
    by_unit: dict[str, list] = {}
    for m in doc.get("metrics", []):
        sv = (m.get("summary") or {})
        if not m.get("samples") and isinstance(sv.get("value"), (int, float)) and not isinstance(sv.get("value"), bool) and m["unit"] in ("ms", "s"):
            by_unit.setdefault(m["unit"], []).append((f"{m['name']} ({m.get('aggregation', '')})", float(sv["value"]), m["status"]))
    for unit, rows in sorted(by_unit.items()):
        if len(rows) >= 2:
            out[f"summary-{unit}"] = charts.bar_chart(rows, charts.Caption(
                f"{exp}: {'latency' if unit == 'ms' else 'durations and recovery times'} ({unit})", unit, src, period,
                "summary values as recorded (aggregation in brackets)", ["single run; not a distribution across runs"]))
    costs = doc["costs"]["entries"]
    if costs:
        counts_cur: dict[str, int] = {}
        for c in costs:
            counts_cur[c["currency"]] = counts_cur.get(c["currency"], 0) + 1
        cur = sorted(counts_cur.items(), key=lambda kv: (-kv[1], kv[0]))[0][0]
        cost_sources = "; ".join(sorted({c.get("source", "") for c in costs if c.get("source")})) or "not recorded"
        rows = []
        for c in costs:
            label = c["kind"].replace("_", " ") + (f" ({c['service']})" if c.get("service") else "")
            v = c["value"]
            key = v["status"]
            if v["value"] is None or c["currency"] != cur:
                rows.append((label + (f" [{c['currency']}]" if c["currency"] != cur else ""), None,
                             key if v["value"] is None else f"{c['currency']} {v['value']} (not converted)"))
            else:
                rows.append((label, float(v["value"]), key))
        out["costs"] = charts.bar_chart(rows, charts.Caption(f"{exp}: cost evidence by kind", cur, cost_sources, period,
                                                             "envelope and estimates are not spending; definitive billed amounts are shown as pending until reconciled",
                                                             [f"amounts in other currencies than {cur} are shown unconverted"]))
    res = doc.get("resources", [])
    if res and any(r["phases"].get("provisioned") and r["phases"].get("after_cleanup") for r in res):
        rows = []
        for phase in ("provisioned", "after_cleanup"):
            known = [r for r in res if r["phases"].get(phase) and r["phases"][phase]["value"] is not None]
            n = sum(1 for r in known if r["phases"][phase]["value"] is True)
            rows.append((phase.replace("_", " "), float(n) if known else None, "observed" if known else "not_collected"))
        out["inventory"] = charts.bar_chart(rows, charts.Caption(f"{exp}: resources before and after cleanup", "resources", src, period,
                                                                 "count of inventoried resources that existed in each phase"))
    return {k: v for k, v in out.items() if v}


def generate(doc: dict, outdir: Path, provider_style: dict | None = None) -> list[Path]:
    outdir = Path(outdir)
    outdir.mkdir(parents=True, exist_ok=True)
    exp = doc["experiment"]
    w = exp.get("window")
    period = f"{w['start']} to {w['end']}" if w else "period not recorded"
    tables = _rows(doc)
    written: list[Path] = []

    def put(name: str, text: str):
        p = outdir / name
        p.write_text(text)
        written.append(p)

    put("cec.json", json.dumps(doc, indent=1, sort_keys=True, ensure_ascii=True) + "\n")
    for name in ("checkpoints", "tests", "metrics", "costs", "resources"):
        buf = io.StringIO()
        wr = csv.writer(buf, lineterminator="\n")
        for r in tables[name]:
            wr.writerow([csv_cell(c) for c in r])
        put(f"{name}.csv", buf.getvalue())
    figs = build_charts(doc, period)
    for k in sorted(figs):
        put(f"chart-{k}.svg", figs[k])
    diags = {}
    for variant in diagram.LAYOUT["variants"]:
        svg = diagram.render(doc, variant, provider_style)
        if svg:
            diags[variant] = svg
            put(f"diagram-{variant}.svg", svg)

    cls = exp["classification"]
    banner = ("This report is retrospective: it was produced from preserved evidence after the experiment, "
              "not by automated collection during the original run." if exp["collection_mode"] == "retrospective" else "")
    sec_html: dict[str, str] = {}
    sec_md: dict[str, str] = {}
    counts = {}
    for x in doc.get("tests", []):
        counts[x["outcome"]] = counts.get(x["outcome"], 0) + 1
    summary = [f"Experiment {exp['id']} — {exp['title']} ({exp['kind']}, authorization {exp.get('authorization', 'not recorded')}).",
               f"Classification: {cls['summary']} [{cls['status']}].",
               f"Provider: {doc['provider']['name']}, region {fmt_value(doc['provider'].get('region'))}.",
               f"Application {doc['application']['repository']} {doc['application']['version']} at {doc['application']['commit']}; "
               f"upstream {doc['application']['upstream']['tag']} ({doc['application']['upstream']['commit']}).",
               "Test outcomes: " + (", ".join(f"{k.replace('_', ' ')} {v}" for k, v in sorted(counts.items())) or "none recorded") + ".",
               f"Cleanup: {doc['cleanup']['status']}; financial reconciliation: {doc['costs']['reconciliation']['status']}."]
    sec_html["Executive summary"] = (f'<p class="banner">{escape(banner)}</p>' if banner else "") + "".join(f"<p>{escape(s)}</p>" for s in summary)
    sec_md["Executive summary"] = (f"> {banner}\n\n" if banner else "") + "\n".join(f"- {s}" for s in summary) + "\n"
    ds = doc.get("dataset") or {}
    ds_rows = [["key", "value"]] + ([["generator", ds["generator"]]] if ds.get("generator") else []) + (
        [["seed", fmt_value(ds["seed"])]] if ds.get("seed") else []) + [[i["key"], fmt_value(i["value"])] for i in ds.get("volume", [])] + (
        [["synthetic", str(ds["synthetic"])]] if "synthetic" in ds else [])
    sec_html["Experiment configuration"] = _html_table(tables["configuration"]) + "<h3>Dataset</h3>" + _html_table(ds_rows)
    sec_md["Experiment configuration"] = _md_table(tables["configuration"]) + "\n### Dataset\n\n" + _md_table(ds_rows)

    def figs_html(keys):
        return "".join(f"<figure>{figs[k] if k in figs else ''}</figure>" for k in keys if k in figs)

    def figs_md(keys):
        return "".join(f"\n![{k}](chart-{k}.svg)\n" for k in keys if k in figs)

    dia_html = "".join(f"<figure>{diags[v]}<figcaption>{escape(diagram.LAYOUT['variant_titles'][v])}</figcaption></figure>" for v in diags)
    dia_md = "".join(f"\n![{diagram.LAYOUT['variant_titles'][v]}](diagram-{v}.svg)\n" for v in diags)
    missing_variants = [diagram.LAYOUT["variant_titles"][v] for v in diagram.LAYOUT["variants"] if v not in diags]
    miss = ("Not drawn (no evidence for that variant): " + "; ".join(missing_variants) + ".") if missing_variants else ""
    sec_html["Resource inventory"] = _html_table(tables["resources"]) + figs_html(["inventory"]) + dia_html + (f'<p class="unavailable">{escape(miss)}</p>' if miss else "")
    sec_md["Resource inventory"] = _md_table(tables["resources"]) + figs_md(["inventory"]) + dia_md + (f"\n_{miss}_\n" if miss else "")
    sec_html["Operational timeline"] = _html_table(tables["checkpoints"]) + figs_html(["timeline", "durations"])
    sec_md["Operational timeline"] = _md_table(tables["checkpoints"]) + figs_md(["timeline", "durations"])
    mkeys = [k for k in figs if k.startswith("metric-") or k.startswith("summary-")]
    sec_html["Performance metrics"] = _html_table(tables["metrics"]) + figs_html(sorted(mkeys))
    sec_md["Performance metrics"] = _md_table(tables["metrics"]) + figs_md(sorted(mkeys))
    sec_html["Functional validation"] = _html_table(tables["tests"]) + figs_html(["tests"])
    sec_md["Functional validation"] = _md_table(tables["tests"]) + figs_md(["tests"])
    sec_html["Security findings"] = _html_table(tables["security"])
    sec_md["Security findings"] = _md_table(tables["security"])
    sec_html["Failure and recovery"] = _html_table(tables["failures"])
    sec_md["Failure and recovery"] = _md_table(tables["failures"])
    rec = doc["costs"]["reconciliation"]
    rec_txt = f"Reconciliation: {rec['status']}." + (f" Next reading: {rec['next_reading']}." if rec.get("next_reading") else "") + (
        f" {rec['note']}" if rec.get("note") else "")
    sec_html["Cost analysis"] = f"<p>{escape(rec_txt)}</p>" + _html_table(tables["costs"]) + figs_html(["costs"])
    sec_md["Cost analysis"] = f"{rec_txt}\n\n" + _md_table(tables["costs"]) + figs_md(["costs"])
    cl = doc["cleanup"]
    cl_rows = [["field", "value"], ["status", cl["status"]], ["verified by", cl.get("verified_by", "not recorded")],
               ["started", cl.get("started_at", "not recorded")], ["finished", cl.get("finished_at", "not recorded")]] + [
        ["residual: " + i["key"], fmt_value(i["value"])] for i in cl.get("residuals", [])]
    sec_html["Cleanup verification"] = _html_table(cl_rows)
    sec_md["Cleanup verification"] = _md_table(cl_rows)
    sec_html["Limitations"] = "<ul>" + "".join(f"<li>{escape(x)}</li>" for x in doc["limitations"]) + "</ul>"
    sec_md["Limitations"] = "\n".join(f"- {x}" for x in doc["limitations"]) + "\n"
    src_rows = [["source", "role", "sha256"]] + [[s["path"], s["role"], s["sha256"]] for s in doc["provenance"]["sources"]]
    gen = doc["provenance"]["generator"]
    man = (f"Generator {gen['name']} {gen['version']}. Every file of this report, with its SHA-256, role and origin, is listed in "
           "MANIFEST.json next to it. A hash proves integrity, not that a measurement is true.")
    sec_html["Evidence manifest"] = f"<p>{escape(man)}</p>" + _html_table(src_rows) + "<p>Transformations:</p><ul>" + "".join(
        f"<li>{escape(t)}</li>" for t in doc["provenance"].get("transformations", [])) + "</ul>"
    sec_md["Evidence manifest"] = f"{man}\n\n" + _md_table(src_rows) + "\nTransformations:\n\n" + "\n".join(
        f"- {t}" for t in doc["provenance"].get("transformations", [])) + "\n"

    title = f"{exp['id']}: {exp['title']}"
    html = ["<!DOCTYPE html>", '<html lang="en"><head><meta charset="utf-8">',
            '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; style-src \'unsafe-inline\'; img-src data:">',
            f"<title>{escape(title)}</title><style>{CSS}</style></head><body>", f"<h1>{escape(title)}</h1>",
            f'<p class="note">Common Evidence Contract {escape(doc["schema"])}; collection mode: {escape(exp["collection_mode"])}.</p>']
    md = [f"# {title}", "", f"_Common Evidence Contract {doc['schema']}; collection mode: {exp['collection_mode']}._", ""]
    for i, s in enumerate(SECTIONS, 1):
        html.append(f"<h2>{i}. {escape(s)}</h2>{sec_html[s]}")
        md.append(f"## {i}. {s}\n\n{sec_md[s]}")
    html.append("</body></html>")
    put("report.html", "\n".join(html) + "\n")
    put("report.md", "\n".join(md))
    return written

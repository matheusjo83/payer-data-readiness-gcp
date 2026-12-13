"""Validate Common Evidence Contract documents: the JSON Schema plus the semantic rules the
schema cannot express (ADR 0015 §2; eef/contracts/conventions.md)."""

from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

from eef.core.schema import Schema
from eef.core.status import NEEDS_VALUE, NO_VALUE

CONTRACTS = Path(__file__).resolve().parents[1] / "contracts"
SCHEMA_ID = "pdr.cec/1.0"
_schema: Schema | None = None

TEST_STATUS = {  # outcome -> statuses that may accompany it
    "passed": {"observed", "validated_offline", "validated_authenticated", "simulated"},
    "failed": {"failed"},
    "observed": {"observed", "simulated", "validated_offline", "validated_authenticated"},
    "not_measured": {"not_collected", "partial", "pending"},
    "partial": {"partial"},
    "error": {"failed"},
    "not_run": {"not_collected", "not_applicable", "pending"},
}


def schema() -> Schema:
    global _schema
    if _schema is None:
        _schema = Schema.load(CONTRACTS / "cec-v1.schema.json")
    return _schema


def _ts(s: str) -> dt.datetime:
    return dt.datetime.fromisoformat(s.replace("Z", "+00:00"))


def _values(o, path="$"):
    """Every value object in the document, with its path."""
    if isinstance(o, dict):
        if "value" in o and "status" in o and set(o) <= {"value", "status", "unit", "source", "note", "evidence"}:
            yield path, o
        for k, v in o.items():
            yield from _values(v, f"{path}.{k}")
    elif isinstance(o, list):
        for i, v in enumerate(o):
            yield from _values(v, f"{path}[{i}]")


def semantic_errors(doc: dict) -> list[str]:
    errs: list[str] = []
    for path, v in _values(doc):
        if v["status"] in NEEDS_VALUE and v["value"] is None:
            errs.append(f"{path}: status {v['status']} needs a value")
        if v["status"] in NO_VALUE and v["value"] is not None:
            errs.append(f"{path}: status {v['status']} must have value null (a missing value is never zero)")
    exp = doc.get("experiment", {})
    w = exp.get("window")
    if w and _ts(w["end"]) < _ts(w["start"]):
        errs.append("$.experiment.window: end before start")
    if exp.get("collection_mode") == "retrospective" and not any("retrospective" in x.lower() for x in doc.get("limitations", [])):
        errs.append("$.limitations: a retrospective document must say so in its limitations")
    seen = set()
    for i, c in enumerate(doc.get("lifecycle", {}).get("checkpoints", [])):
        p = f"$.lifecycle.checkpoints[{i}]"
        if c["name"] in seen:
            errs.append(f"{p}: duplicate checkpoint {c['name']}")
        seen.add(c["name"])
        if c.get("started_at") and c.get("ended_at") and _ts(c["ended_at"]) < _ts(c["started_at"]):
            errs.append(f"{p}: ended before it started")
        if c["status"] == "failed" and not c.get("errors"):
            errs.append(f"{p}: a failed checkpoint lists its errors")
        if c["status"] in ("not_collected", "partial", "not_applicable") and not c.get("limitations"):
            errs.append(f"{p}: status {c['status']} needs a limitation saying why")
    for i, t in enumerate(doc.get("tests", [])):
        if t["status"] not in TEST_STATUS.get(t["outcome"], set()):
            errs.append(f"$.tests[{i}] ({t['id']}): outcome {t['outcome']} with status {t['status']}")
    for i, m in enumerate(doc.get("metrics", [])):
        p = f"$.metrics[{i}] ({m['name']})"
        if m.get("extrapolation") and m["status"] != "hypothesis":
            errs.append(f"{p}: an extrapolation is a hypothesis")
        if m["status"] in NO_VALUE and m.get("samples"):
            errs.append(f"{p}: status {m['status']} with samples")
        summary_value = (m.get("summary") or {}).get("value")
        if m["status"] == "observed" and not m.get("samples") and summary_value is None:
            errs.append(f"{p}: observed metric without samples or summary")
        if m.get("samples") and m.get("interval_s") is None and m.get("aggregation") != "sample":
            errs.append(f"{p}: samples need interval_s or aggregation 'sample'")
    for i, c in enumerate(doc.get("costs", {}).get("entries", [])):
        p = f"$.costs.entries[{i}] ({c['kind']})"
        v = c["value"]
        if c["kind"] in ("billed_gross", "net", "credits", "discounts") and v["status"] in ("validated_authenticated", "observed"):
            if not c.get("source"):
                errs.append(f"{p}: a billed figure needs its billing source")
            if v["value"] == 0 and not v.get("evidence"):
                errs.append(f"{p}: a billed zero needs explicit evidence")
        if c["kind"] == "provisional_observation" and v["status"].startswith("validated"):
            errs.append(f"{p}: a provisional observation is not a validated cost")
        if c["kind"] == "estimate" and v["status"] not in ("estimated", "hypothesis"):
            errs.append(f"{p}: an estimate has status estimated or hypothesis")
        if c.get("fx") and c["fx"]["status"] not in ("observed", "estimated", "hypothesis"):
            errs.append(f"{p}: exchange rate status must be observed, estimated or hypothesis")
    rec = doc.get("costs", {}).get("reconciliation", {})
    billed = [c for c in doc.get("costs", {}).get("entries", []) if c["kind"] in ("billed_gross", "net")]
    if rec.get("status") == "validated_authenticated" and not any(c["value"]["status"] == "validated_authenticated" for c in billed):
        errs.append("$.costs.reconciliation: validated without a validated billed figure")
    ids = {r["id"] for r in doc.get("resources", [])}
    for i, r in enumerate(doc.get("relations", [])):
        if r["from"] not in ids or r["to"] not in ids:
            errs.append(f"$.relations[{i}]: refers to a resource not in the inventory")
    return errs


def platform_schemas() -> dict[str, Schema]:
    """Latest extension schema per platform name found in contracts/platform/."""
    out: dict[str, tuple[tuple[int, ...], Schema]] = {}
    for f in sorted((CONTRACTS / "platform").glob("*-v*.schema.json")):
        name, ver = f.name[: -len(".schema.json")].rsplit("-v", 1)
        key = tuple(int(x) for x in ver.split("."))
        if name not in out or key > out[name][0]:
            out[name] = (key, Schema.load(f))
    return {k: v for k, (_, v) in out.items()}


def platform_errors(doc: dict) -> list[str]:
    errs = []
    schemas = platform_schemas()
    for name, ext in (doc.get("platform") or {}).items():
        if name in schemas:
            errs += [e.replace("$", f"$.platform.{name}", 1) for e in schemas[name].errors(ext)]
    return errs


def validate(doc: dict) -> list[str]:
    errs = schema().errors(doc)
    if errs:
        return errs  # semantic rules assume the structure
    return semantic_errors(doc) + platform_errors(doc)


def load_and_validate(path: str | Path) -> list[str]:
    return validate(json.loads(Path(path).read_text()))

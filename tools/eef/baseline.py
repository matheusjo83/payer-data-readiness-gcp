"""Conditions of a baseline, as an extension of a `pdr.cec/1.0` document (doc 109). Offline; no cloud, no credential.

The contract and the published kit 1.0.0 do not change: the core accepts any object in `extensions`, and this module checks this one. A
document without the extension stays valid. `compare` says whether two documents may be compared, and why not; it never says which is better.
"""

from __future__ import annotations

import re
from pathlib import Path

from eef.core.schema import Schema
from eef.core.status import NEEDS_VALUE, NO_VALUE, not_collected

KEY = "pdr.eef.baseline/1.0"
PHASES = ("provision", "process", "publish", "shutdown", "process_cpu")
MEASURED = {"observed", "validated_offline", "validated_authenticated"}
_SHA = re.compile(r"[0-9a-f]{64}")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
_schema = Schema.load(Path(__file__).with_name("baseline-v1.schema.json"))


def empty(*, environment: str, arm: str = "single", why: str = "not recorded in this run") -> dict:
    """A complete extension in which nothing is known yet. `provisional` starts as true."""
    def group(*names, **units):
        return {n: not_collected(why) for n in names} | {n: not_collected(why, unit=u) for n, u in units.items()}
    return {"schema": KEY, "contract": not_collected(why), "provisional": True, "environment": environment, "arm": arm, "scale": not_collected(why),
            "cloud_package": group("digest") | {"description": ""}, "engine": group("duckdb", "ducklake", "pyarrow", "postgresql"),
            "generator": group("timezone", "version", "program_sha256", "seed", "clinician_seed", "population", "reference_date", "dataset_sha256"),
            "ndc": group("published", "sha256"), "rounding": group("score_tolerance", rows="count") | {"cases": []},
            "phases": group(**dict.fromkeys(PHASES, "s")), "unit_cost": group(per_run="USD", per_million_records="USD")}


def _values(o, path=""):
    if isinstance(o, dict):
        if "value" in o and "status" in o:
            yield path, o
        else:
            for k, v in o.items():
                yield from _values(v, f"{path}.{k}" if path else k)


def errors(doc: dict) -> list[str]:
    """Problems of the extension; none if the document does not have it."""
    ext = (doc.get("extensions") or {}).get(KEY)
    if ext is None:
        return []
    out = _schema.errors(ext)
    if out:
        return out
    for path, v in _values(ext):
        value, status = v["value"], v["status"]
        if status in NEEDS_VALUE and value is None or status in NO_VALUE and value is not None:
            out.append(f"{path}: value and status disagree")
        if value is None:
            continue
        group, _, name = path.rpartition(".")
        if ("sha256" in name or name == "digest") and not (isinstance(value, str) and _SHA.fullmatch(value.removeprefix("sha256:"))):
            out.append(f"{path}: not a SHA-256")
        if name in ("published", "reference_date") and not (isinstance(value, str) and _DATE.fullmatch(value)):
            out.append(f"{path}: not a date YYYY-MM-DD")
        unit = {"phases": "s", "unit_cost": "USD"}.get(group) or ("count" if path == "rounding.rows" else None)
        if unit and v.get("unit") != unit:
            out.append(f"{path}: the unit must be {unit}")
        if unit or path in ("scale", "rounding.score_tolerance", "generator.population"):
            if isinstance(value, str) or not 0 <= value < float("inf"):
                out.append(f"{path}: not a number of zero or more")
            elif value == 0 and unit == "s":
                out.append(f"{path}: a phase of zero seconds is a phase that was not measured")
    r = ext["rounding"]
    if r["rows"]["value"] is None and r["cases"]:
        out.append("rounding: cases without the number of rows")
    if r["rows"]["value"] is not None and r["rows"]["value"] != sum(c["rows"] for c in r["cases"]):
        out.append("rounding.rows: not the sum of the cases")
    for c in r["cases"]:
        if c["experiment"] != doc["experiment"]["id"]:
            out.append("rounding: a case of another experiment does not count here")
        if c["decision"] == "accepted" and not c["approval"]:
            out.append("rounding: accepted without an approval")
    if not ext["provisional"] and (ext["contract"]["value"] is None or not doc["application"]["upstream"].get("tag")):
        out.append("not provisional, but without a released tag or a contract")
    return out


# what must be the same, by the question asked
_DATA = tuple(f"generator.{n}" for n in ("timezone", "version", "program_sha256", "seed", "clinician_seed", "population", "reference_date", "dataset_sha256"))
_INPUT = ("scale", *_DATA, "ndc.sha256")
SAME = {"provider": ("contract", *_INPUT, "engine.duckdb", "engine.ducklake", "engine.pyarrow", "engine.postgresql", "rounding.score_tolerance"),
        "version": (*_INPUT, "rounding.score_tolerance")}


def compare(a: dict, b: dict, question: str) -> list[str]:
    """Reasons not to compare; empty means that the conditions allow it.
    provider: the same baseline in two clouds. version: two baselines in the same provider, which shows how the product evolved, not a
    difference between clouds. What one side does not know is a reason."""
    if question not in SAME:
        raise ValueError("question: provider or version")
    exts = [(d.get("extensions") or {}).get(KEY) for d in (a, b)]
    if None in exts:
        return ["a document does not record its conditions: it is history, not a side of a comparison"]
    out = [f"invalid: {e}" for d in (a, b) for e in errors(d)]
    if out:
        return out
    if any(d["experiment"]["collection_mode"] == "simulated" for d in (a, b)):
        out.append("a side is simulated")
    known = [dict(_values(e)) for e in exts]
    for name in (*SAME[question], "cloud_package.digest"):
        x, y = known[0][name], known[1][name]
        if x["value"] is None or y["value"] is None or not {x["status"], y["status"]} <= MEASURED:
            out.append(f"not known on both sides: {name}")
        elif name != "cloud_package.digest" and x["value"] != y["value"]:
            out.append(f"different: {name}")
    if exts[0]["environment"] != exts[1]["environment"]:
        out.append("different: environment (a local measure is not a cloud measure)")
    names = [d["provider"]["name"] for d in (a, b)]
    if question == "provider":
        up = [d["application"]["upstream"] for d in (a, b)]
        if up[0].get("commit") != up[1].get("commit"):
            out.append("different: upstream commit")
        if exts[0]["arm"] != exts[1]["arm"]:
            out.append("different: arm")
        if names[0] == names[1]:
            out.append("the provider is the same")
        if "local" in names or exts[0]["environment"] == "local":
            out.append("a local run says nothing about providers")
        if any(e["provisional"] for e in exts):
            out.append("the baseline is provisional")
    elif names[0] != names[1]:
        out.append("different: provider")
    return out

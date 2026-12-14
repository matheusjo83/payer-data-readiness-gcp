"""Comparators (0.5-01; doc 41 §5). Each returns {"equal": bool, "level": ..., "details": {...}}.

Levels are kept apart: `binary` (bytes), `semantic` (canonical content), `structural` (schema,
counts, keys). No comparator uses a tolerance unless the case declares one with a justification
(`aggregates`); floats are compared exactly by default. Comparators never decide the state on
their own: the runner turns `equal` into EQUIVALENT or DIVERGENT only when both artifacts were
verified; anything unreadable raises `Unreadable` (INCONCLUSIVE, never DIVERGENT).
"""

from __future__ import annotations

import hashlib
import json
import re
from collections import Counter

from tools.images.dataset_equivalence import Unparseable, canonical


class Unreadable(ValueError):
    """An artifact could not be parsed: the comparison cannot decide."""


def _canon(o) -> str:
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def binary(a: bytes, b: bytes) -> dict:
    ha, hb = hashlib.sha256(a).hexdigest(), hashlib.sha256(b).hexdigest()
    return {"equal": ha == hb, "level": "binary", "details": {"sha256_reference": ha, "sha256_candidate": hb}}


def json_semantic(a, b) -> dict:
    """Canonical JSON equality (key order and whitespace ignored; types, nulls, array order kept)."""
    diffs = _diff(a, b, "$", [])
    return {"equal": not diffs, "level": "semantic", "details": {"differences": diffs[:50], "difference_count": len(diffs)}}


def _diff(a, b, path, out):
    if type(a) is not type(b):
        out.append({"path": path, "kind": "type", "reference": type(a).__name__, "candidate": type(b).__name__})
    elif isinstance(a, dict):
        for k in sorted(set(a) | set(b)):
            if k not in b:
                out.append({"path": f"{path}.{k}", "kind": "missing_in_candidate"})
            elif k not in a:
                out.append({"path": f"{path}.{k}", "kind": "extra_in_candidate"})
            else:
                _diff(a[k], b[k], f"{path}.{k}", out)
    elif isinstance(a, list):
        if len(a) != len(b):
            out.append({"path": path, "kind": "length", "reference": len(a), "candidate": len(b)})
        for i, (x, y) in enumerate(zip(a, b)):
            _diff(x, y, f"{path}[{i}]", out)
    elif a != b:
        out.append({"path": path, "kind": "value"})
    return out


def records_multiset(a_lines: list[bytes], b_lines: list[bytes], level: str = "semantic", normalize=None) -> dict:
    """NDJSON records as a multiset (duplicates count; order ignored). `normalize`: callable on
    each parsed record (declared rules only)."""
    def ms(lines):
        c = Counter()
        for ln in lines:
            if not ln.strip():
                continue
            if level == "binary":
                c[ln.rstrip(b"\r\n")] += 1
                continue
            try:
                rec = json.loads(ln)
            except ValueError:
                raise Unreadable("a record is not JSON") from None
            if normalize:
                rec = normalize(rec)
            c[_canon(rec)] += 1
        return c
    a, b = ms(a_lines), ms(b_lines)
    only_a, only_b = a - b, b - a
    return {"equal": a == b, "level": level, "details": {
        "records_reference": sum(a.values()), "records_candidate": sum(b.values()),
        "missing_in_candidate": sum(only_a.values()), "extra_in_candidate": sum(only_b.values()),
        "duplicates_reference": sum(v - 1 for v in a.values() if v > 1),
        "duplicates_candidate": sum(v - 1 for v in b.values() if v > 1)}}


def tables(ref: dict, cand: dict, key: list[str] | None = None) -> dict:
    """ref/cand: {"columns": [{"name", "type", "nullable"}], "rows": [dict]}. Schema, types,
    nullability, counts, key uniqueness, duplicates and EXCEPT ALL both ways."""
    d: dict = {}
    sc_r = [(c["name"], c["type"], bool(c.get("nullable", True))) for c in ref["columns"]]
    sc_c = [(c["name"], c["type"], bool(c.get("nullable", True))) for c in cand["columns"]]
    d["schema_equal"] = sc_r == sc_c
    if not d["schema_equal"]:
        nr, nc = {c[0]: c for c in sc_r}, {c[0]: c for c in sc_c}
        d["schema"] = {"missing_columns": sorted(set(nr) - set(nc)), "extra_columns": sorted(set(nc) - set(nr)),
                       "type_changes": sorted(k for k in set(nr) & set(nc) if nr[k][1] != nc[k][1]),
                       "nullability_changes": sorted(k for k in set(nr) & set(nc) if nr[k][2] != nc[k][2]),
                       "order_changed": [c[0] for c in sc_r] != [c[0] for c in sc_c] and set(nr) == set(nc)}
    nulls = []
    for col in ref["columns"]:
        if not col.get("nullable", True):
            for side, t in (("reference", ref), ("candidate", cand)):
                if any(r.get(col["name"]) is None for r in t["rows"]):
                    nulls.append({"column": col["name"], "side": side})
    d["null_violations"] = nulls
    ms = records_multiset([_canon(r).encode() for r in ref["rows"]], [_canon(r).encode() for r in cand["rows"]])["details"]
    d["rows"] = ms
    if key:
        def keys(t):
            return Counter(tuple(r.get(k) for k in key) for r in t["rows"])
        kr, kc = keys(ref), keys(cand)
        d["key"] = {"columns": key, "duplicate_keys_reference": sum(1 for v in kr.values() if v > 1),
                    "duplicate_keys_candidate": sum(1 for v in kc.values() if v > 1),
                    "keys_missing_in_candidate": len(set(kr) - set(kc)), "keys_extra_in_candidate": len(set(kc) - set(kr))}
    equal = (d["schema_equal"] and not nulls and ms["missing_in_candidate"] == 0 and ms["extra_in_candidate"] == 0
             and ms["records_reference"] == ms["records_candidate"]
             and (not key or (d["key"]["duplicate_keys_candidate"] == d["key"]["duplicate_keys_reference"])))
    return {"equal": equal, "level": "structural+semantic", "details": d}


def referential(child_rows: list[dict], fk: str, parent_rows: list[dict], pk: str) -> dict:
    parents = {r.get(pk) for r in parent_rows}
    orphans = [r.get(fk) for r in child_rows if r.get(fk) is not None and r.get(fk) not in parents]
    return {"equal": not orphans, "level": "structural", "details": {"orphans": len(orphans)}}


def aggregates(ref: dict, cand: dict, tolerance: dict | None = None) -> dict:
    """Named aggregate values. Exact by default; a tolerance must be declared per name with a
    justification ({"name": {"abs": x, "why": "..."}}), never applied implicitly."""
    tol = tolerance or {}
    for name, t in tol.items():
        if not t.get("why"):
            raise ValueError(f"tolerance for {name} has no justification")
    diffs = []
    for k in sorted(set(ref) | set(cand)):
        if k not in ref or k not in cand:
            diffs.append({"name": k, "kind": "missing" if k not in cand else "extra"})
            continue
        a, b = ref[k], cand[k]
        if type(a) is not type(b):
            diffs.append({"name": k, "kind": "type"})
        elif a != b and not (k in tol and isinstance(a, (int, float)) and abs(a - b) <= tol[k]["abs"]):
            diffs.append({"name": k, "kind": "value"})
    return {"equal": not diffs, "level": "semantic", "details": {"differences": diffs, "tolerances_used": sorted(tol)}}


def dbt_results(ref: dict, cand: dict) -> dict:
    """dbt run_results.json: per node, status and failures. Timing and execution metadata are
    not read (they are dimension E)."""
    def nodes(rr):
        try:
            return {r["unique_id"]: (r["status"], r.get("failures")) for r in rr["results"]}
        except (KeyError, TypeError):
            raise Unreadable("not a dbt run_results document") from None
    a, b = nodes(ref), nodes(cand)
    changed = sorted(k for k in set(a) & set(b) if a[k] != b[k])
    d = {"nodes_reference": len(a), "nodes_candidate": len(b), "missing_in_candidate": sorted(set(a) - set(b))[:50],
         "extra_in_candidate": sorted(set(b) - set(a))[:50], "status_or_failures_changed": changed[:50],
         "status_counts_reference": dict(Counter(s for s, _ in a.values())),
         "status_counts_candidate": dict(Counter(s for s, _ in b.values()))}
    return {"equal": a == b, "level": "semantic", "details": d}


def fhir_resources(a_lines: list[bytes], b_lines: list[bytes], normalize=None) -> dict:
    """FHIR NDJSON as a semantic multiset; resources without resourceType are unreadable."""
    for ln in a_lines + b_lines:
        if ln.strip():
            try:
                if "resourceType" not in json.loads(ln):
                    raise Unreadable("a record has no resourceType")
            except ValueError:
                raise Unreadable("a record is not JSON") from None
    r = records_multiset(a_lines, b_lines, normalize=normalize)
    r["level"] = "semantic (FHIR)"
    return r


def validation_summary(ref: dict, cand: dict) -> dict:
    """Validator summaries: {profile: {"errors": n, "warnings": n, "information": n}} exact."""
    return aggregates({f"{p}.{k}": v for p, m in ref.items() for k, v in m.items()},
                      {f"{p}.{k}": v for p, m in cand.items() for k, v in m.items()})


def api_checks(ref: list[dict], cand: list[dict]) -> dict:
    """API operations: [{"check", "method", "path", "status", "outcome"}]; compared per check."""
    a = {c["check"]: (c.get("method"), c.get("path"), c.get("status"), c.get("outcome")) for c in ref}
    b = {c["check"]: (c.get("method"), c.get("path"), c.get("status"), c.get("outcome")) for c in cand}
    diffs = [{"check": k, "kind": "missing" if k not in b else "extra" if k not in a else
              ("http_status" if a[k][2] != b[k][2] else "outcome" if a[k][3] != b[k][3] else "request")}
             for k in sorted(set(a) | set(b)) if a.get(k) != b.get(k)]
    return {"equal": not diffs, "level": "semantic", "details": {"checks_reference": len(a), "checks_candidate": len(b),
                                                                  "differences": diffs[:50]}}


def authorization(ref: dict, cand: dict) -> dict:
    """Allow/deny decisions per (principal, action, resource): {"key": "allow"|"deny"}."""
    diffs = [{"case": k, "reference": ref.get(k), "candidate": cand.get(k)} for k in sorted(set(ref) | set(cand))
             if ref.get(k) != cand.get(k)]
    widened = [x["case"] for x in diffs if x["reference"] == "deny" and x["candidate"] == "allow"]
    return {"equal": not diffs, "level": "semantic", "details": {"differences": diffs[:50], "widened": widened}}


OUTCOME_LINE = re.compile(r"^\s*(ok|FAIL|FAILED|ERROR|not ok|PASS|SKIP)\b[ :]*(.*)$")
UNITTEST_RESULT = re.compile(r"^(OK|FAILED)\b(.*)$|^Ran (\d+) tests?")
# unittest -v: "test_name (module.Class.test_name) ... ok" (outcome per test, by name)
UNITTEST_VERBOSE = re.compile(r"^(test\w*) \(([\w.]+)\) \.\.\. (ok|FAIL|ERROR|skipped|expected failure|unexpected success)\b")


def check_outcomes(text: str) -> dict:
    """Outcome lines of a self-test or unittest log: ("ok", name) multiset, the unittest count and
    result line. Free text (progress, paths) is not compared here."""
    lines = text.splitlines()
    outcomes = Counter()
    ran, result = None, None
    for ln in lines:
        v = UNITTEST_VERBOSE.match(ln)
        m = OUTCOME_LINE.match(ln)
        if v:
            outcomes[(v.group(3), f"{v.group(2)}")] += 1
        elif m:
            outcomes[(m.group(1), m.group(2).strip())] += 1
        u = UNITTEST_RESULT.match(ln.strip())
        if u:
            if u.group(3):
                ran = int(u.group(3))
            elif u.group(1):
                result = (u.group(1) + (u.group(2) or "")).strip()
    return {"outcomes": outcomes, "ran": ran, "result": result}


def logs_outcomes(ref_text: str, cand_text: str, ref_exit: int, cand_exit: int) -> dict:
    a, b = check_outcomes(ref_text), check_outcomes(cand_text)
    only_a, only_b = a["outcomes"] - b["outcomes"], b["outcomes"] - a["outcomes"]
    d = {"exit_reference": ref_exit, "exit_candidate": cand_exit, "outcome_lines_reference": sum(a["outcomes"].values()),
         "outcome_lines_candidate": sum(b["outcomes"].values()), "only_in_reference": [list(k) for k in only_a][:30],
         "only_in_candidate": [list(k) for k in only_b][:30], "unittest_ran": [a["ran"], b["ran"]],
         "unittest_result": [a["result"], b["result"]]}
    evidence = sum(a["outcomes"].values()) + (1 if a["ran"] is not None else 0)
    if evidence == 0:
        raise Unreadable("the reference log holds no outcome line and no unittest summary: nothing to compare")
    equal = (ref_exit == cand_exit and a["outcomes"] == b["outcomes"] and a["ran"] == b["ran"] and a["result"] == b["result"])
    return {"equal": equal, "level": "semantic (check outcomes)", "details": d}


def normalized_text(ref_text: str, cand_text: str, ref_exit: int, cand_exit: int) -> dict:
    """Whole log text after the declared rules, line by line, plus exit codes. For deterministic
    summaries without outcome lines (e.g. the SQL on FHIR conformance summary)."""
    a, b = ref_text.splitlines(), cand_text.splitlines()
    if not a:
        raise Unreadable("the reference log is empty: nothing to compare")
    diff = [i for i, (x, y) in enumerate(zip(a, b)) if x != y]
    equal = ref_exit == cand_exit and a == b
    return {"equal": equal, "level": "semantic (normalized text)", "details": {
        "exit_reference": ref_exit, "exit_candidate": cand_exit, "lines_reference": len(a), "lines_candidate": len(b),
        "first_differing_lines": diff[:10]}}


__all__ = ["normalized_text", "Unreadable", "Unparseable", "canonical", "binary", "json_semantic", "records_multiset", "tables", "referential",
           "aggregates", "dbt_results", "fhir_resources", "validation_summary", "api_checks", "authorization", "check_outcomes",
           "logs_outcomes"]

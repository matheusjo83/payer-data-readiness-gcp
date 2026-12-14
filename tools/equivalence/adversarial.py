"""Adversarial scenarios for the harness (0.5-01; doc 41 §8). All SIMULATED on synthetic fixtures.

Each scenario mutates a synthetic reference artifact into a candidate and states the expected
harness state. The scenarios cover the injected faults of the brief (missing, extra, duplicate,
changed value or type, missing required field, schema divergence, aggregate change, FHIR change,
authorization difference, incomplete result, corrupted artifact, wrong provenance, wrong
baseline, excessive normalization, false equivalence, execution failure) and the legitimate
differences that must NOT diverge (record order, operational metadata, key order, timing).
"""

from __future__ import annotations

import copy
import hashlib
import json

from tools.equivalence import compare as C
from tools.equivalence import normalize as N
from tools.equivalence import provenance as P
from tools.equivalence import states as S

COLUMNS = [{"name": "member_id", "type": "VARCHAR", "nullable": False}, {"name": "plan", "type": "VARCHAR", "nullable": True},
           {"name": "paid", "type": "DECIMAL(12,2)", "nullable": True}]
ROWS = [{"member_id": "M001", "plan": "P1", "paid": "10.00"}, {"member_id": "M002", "plan": "P1", "paid": "0.00"},
        {"member_id": "M003", "plan": "P2", "paid": "125.50"}]
FHIR = [{"resourceType": "Patient", "id": "p1", "meta": {"versionId": "1", "lastUpdated": "2026-01-01T00:00:00Z"}, "gender": "female"},
        {"resourceType": "ExplanationOfBenefit", "id": "e1", "meta": {"versionId": "1", "lastUpdated": "2026-01-01T00:00:00Z"},
         "patient": {"reference": "Patient/p1"}, "total": [{"amount": {"value": 10.0, "currency": "USD"}}]}]
DBT = {"results": [{"unique_id": "test.pdr.assert_fhir_references_resolve", "status": "pass", "failures": 0, "execution_time": 0.4},
                   {"unique_id": "model.pdr.fct_claims", "status": "success", "failures": None, "execution_time": 2.1}]}
API = [{"check": "patient-read", "method": "GET", "path": "/Patient/p1", "status": 200, "outcome": "ok"},
       {"check": "eob-search", "method": "GET", "path": "/ExplanationOfBenefit?patient=p1", "status": 200, "outcome": "ok"}]
AUTHZ = {"member-a:read:Patient/p1": "allow", "member-b:read:Patient/p1": "deny", "provider:read:Group/attributed": "allow"}
LOG = "ok   a\nok   b\n----\nRan 2 tests in 0.101s\n\nOK\n"


def _lines(recs):
    return [json.dumps(r).encode() for r in recs]


def _table(rows=None, columns=None):
    return {"columns": copy.deepcopy(columns or COLUMNS), "rows": copy.deepcopy(rows if rows is not None else ROWS)}


def _decide(fn, both_completed=True):
    """The harness decision: infrastructure or unreadable -> INCONCLUSIVE; else equal or not."""
    if not both_completed:
        return S.INCONCLUSIVE, None
    try:
        r = fn()
    except (C.Unreadable, P.IntegrityError, P.BaselineMismatch, N.RuleError, ValueError) as e:
        return S.INCONCLUSIVE, {"error": type(e).__name__}
    return (S.EQUIVALENT if r["equal"] else S.DIVERGENT), r


def _fhir_norm(rec):
    return N.document(rec, ["fhir-meta-operational"])[0]


def scenarios() -> list[dict]:
    t = _table
    out = []

    def add(sid, title, expected, fn, both_completed=True, legitimate=False):
        out.append({"id": sid, "title": title, "expected": expected, "fn": fn, "both_completed": both_completed, "legitimate": legitimate})

    add("ADV-01", "missing record", S.DIVERGENT, lambda: C.tables(t(), t(ROWS[:2]), key=["member_id"]))
    add("ADV-02", "extra record", S.DIVERGENT, lambda: C.tables(t(), t(ROWS + [{"member_id": "M004", "plan": "P2", "paid": "1.00"}]), key=["member_id"]))
    add("ADV-03", "duplicate record", S.DIVERGENT, lambda: C.tables(t(), t(ROWS + [ROWS[0]]), key=["member_id"]))
    add("ADV-04", "changed value", S.DIVERGENT, lambda: C.tables(t(), t([ROWS[0], ROWS[1], {**ROWS[2], "paid": "125.51"}])))
    add("ADV-05", "changed type (string -> number)", S.DIVERGENT,
        lambda: C.records_multiset(_lines(ROWS), _lines([ROWS[0], ROWS[1], {**ROWS[2], "paid": 125.5}])))
    add("ADV-06", "required field missing (null in non-nullable column)", S.DIVERGENT,
        lambda: C.tables(t(), t([ROWS[0], ROWS[1], {**ROWS[2], "member_id": None}])))
    add("ADV-07", "schema divergence (column type changed)", S.DIVERGENT,
        lambda: C.tables(t(), t(columns=[COLUMNS[0], COLUMNS[1], {**COLUMNS[2], "type": "DOUBLE"}])))
    add("ADV-08", "aggregate change", S.DIVERGENT, lambda: C.aggregates({"claims": 3, "paid_total": "135.50"}, {"claims": 3, "paid_total": "135.40"}))
    add("ADV-09", "FHIR resource change (reference retargeted)", S.DIVERGENT,
        lambda: C.fhir_resources(_lines(FHIR), _lines([FHIR[0], {**FHIR[1], "patient": {"reference": "Patient/p2"}}]), normalize=_fhir_norm))
    add("ADV-10", "authorization difference (deny becomes allow)", S.DIVERGENT,
        lambda: C.authorization(AUTHZ, {**AUTHZ, "member-b:read:Patient/p1": "allow"}))
    add("ADV-11", "incomplete result (truncated NDJSON line)", S.INCONCLUSIVE,
        lambda: C.fhir_resources(_lines(FHIR), [_lines(FHIR)[0], _lines(FHIR)[1][:40]]))
    add("ADV-12", "corrupted artifact (digest differs from the recorded one)", S.INCONCLUSIVE,
        lambda: (_ for _ in ()).throw(P.IntegrityError("digest differs")))
    add("ADV-13", "wrong provenance (artifact not produced from the declared input)", S.INCONCLUSIVE,
        lambda: _provenance_check({"input_sha256": "a" * 64}, {"input_sha256": "b" * 64}))
    add("ADV-14", "wrong baseline (not the pinned commit)", S.INCONCLUSIVE,
        lambda: P.check_baseline({"repository": "matheusjo83/payer-data-readiness", "version": "v3.9.0",
                                  "commit": "7920c4d0000000000000000000000000000000000"}))
    add("ADV-15", "excessive normalization (rule naming a business field)", S.INCONCLUSIVE,
        lambda: _excessive_rule())
    add("ADV-16", "false equivalence (empty candidate vs empty reference log)", S.INCONCLUSIVE,
        lambda: C.logs_outcomes("progress only\n", "progress only\n", 0, 0))
    add("ADV-17", "execution failure (candidate container did not start)", S.INCONCLUSIVE, lambda: None, both_completed=False)
    add("ADV-18", "dbt node status changed (pass -> fail)", S.DIVERGENT,
        lambda: C.dbt_results(DBT, {"results": [{**DBT["results"][0], "status": "fail", "failures": 3}, DBT["results"][1]]}))
    add("ADV-19", "HTTP status changed (200 -> 403)", S.DIVERGENT, lambda: C.api_checks(API, [API[0], {**API[1], "status": 403, "outcome": "denied"}]))
    add("ADV-20", "check outcome changed in a log (ok -> FAIL)", S.DIVERGENT,
        lambda: C.logs_outcomes(LOG, LOG.replace("ok   b", "FAIL b"), 0, 0))
    add("ADV-21", "exit code changed with identical output", S.DIVERGENT, lambda: C.logs_outcomes(LOG, LOG, 0, 1))
    add("ADV-22", "undeclared tolerance on an aggregate is refused", S.INCONCLUSIVE,
        lambda: C.aggregates({"x": 1.0}, {"x": 1.01}, tolerance={"x": {"abs": 0.1}}))
    add("ADV-23", "extra file in the candidate tree is not hidden by the tree rule", S.DIVERGENT,
        lambda: _tree({"a.py": "1", ".dockerignore": "2"}, {"a.py": "1", "b.py": "3"}))
    # legitimate differences: must stay EQUIVALENT
    add("LEG-01", "record order differs", S.EQUIVALENT, lambda: C.tables(t(), t(list(reversed(ROWS))), key=["member_id"]), legitimate=True)
    add("LEG-02", "FHIR server metadata differs (meta.versionId / lastUpdated)", S.EQUIVALENT,
        lambda: C.fhir_resources(_lines(FHIR), _lines([{**r, "meta": {"versionId": "7", "lastUpdated": "2026-02-02T00:00:00Z"}} for r in FHIR]),
                                 normalize=_fhir_norm), legitimate=True)
    add("LEG-03", "JSON key order and whitespace differ", S.EQUIVALENT,
        lambda: C.json_semantic(json.loads('{"a":1,"b":[1,2]}'), json.loads('{ "b": [1, 2], "a": 1 }')), legitimate=True)
    add("LEG-04", "test timing and temporary paths differ", S.EQUIVALENT,
        lambda: C.logs_outcomes(N.text(LOG + "wrote /tmp/tmpabc12345/x\n", ["unittest-timing", "tmp-paths"])[0],
                                N.text(LOG.replace("0.101", "9.999") + "wrote /tmp/tmpzzz99999/x\n", ["unittest-timing", "tmp-paths"])[0], 0, 0),
        legitimate=True)
    add("LEG-05", "dbt execution time differs", S.EQUIVALENT,
        lambda: C.dbt_results(DBT, {"results": [{**r, "execution_time": 99} for r in DBT["results"]]}), legitimate=True)
    add("LEG-06", "report generation timestamp differs", S.EQUIVALENT,
        lambda: C.json_semantic(N.document({"generated_at": "2026-01-01T00:00:00Z", "passed": 3}, ["generated-at"])[0],
                                N.document({"generated_at": "2026-12-13T00:00:00Z", "passed": 3}, ["generated-at"])[0]), legitimate=True)
    add("LEG-07", "image build drops the context's .dockerignore (declared tree rule)", S.EQUIVALENT,
        lambda: _tree({"a.py": "1", ".dockerignore": "2"}, {"a.py": "1"}), legitimate=True)
    return out


def _tree(ref, cand):
    from tools.equivalence.run import TREE_RULES, tree_compare
    return tree_compare(ref, cand, TREE_RULES)


def _provenance_check(declared: dict, observed: dict) -> dict:
    if declared["input_sha256"] != observed["input_sha256"]:
        raise P.IntegrityError("artifact provenance does not match the declared input")
    return {"equal": True}


def _excessive_rule():
    bad = N.Rule("hide-amounts", "json", "would make claims match", ("amount",), "high", paths=("**.amount",))
    N.RULES[bad.id] = bad
    try:
        return N.document({"amount": 1}, [bad.id])
    finally:
        del N.RULES[bad.id]


def run_all() -> dict:
    results = []
    for sc in scenarios():
        state, res = _decide(sc["fn"], sc["both_completed"])
        results.append({"id": sc["id"], "title": sc["title"], "expected": sc["expected"], "state": state, "ok": state == sc["expected"],
                        "legitimate_difference": sc["legitimate"], "evidence": "simulated",
                        "details": (res or {}).get("details") if isinstance(res, dict) and "details" in res else res})
    body = json.dumps([{k: r[k] for k in ("id", "expected", "state")} for r in results], sort_keys=True).encode()
    return {"schema": "pdr.equivalence-adversarial/1.0", "class": "simulated (synthetic fixtures; no real data, no real system)",
            "scenarios": len(results), "all_as_expected": all(r["ok"] for r in results), "digest": hashlib.sha256(body).hexdigest(),
            "results": results}

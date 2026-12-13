"""Contract of an equivalence run: schema `pdr.equivalence/1.0` (0.5-01; doc 41 §4).

A run record holds: run identity; baseline (the pin, verified); candidate (what is compared with
the baseline, with its digest); seeds, dataset (with its class), configuration, versions and
dependencies of each side; the cases (inputs, outputs, metrics, criterion, comparator,
normalization, state, evidence class); the global verdict; provenance; limitations.

Dataset classes: original (the baseline's own data), regenerated (produced again from the same
seed and settings), synthetic_fixture (made for tests), retrospective (an earlier artifact reused,
not re-run), measured (produced and compared in this run).
Evidence classes per case: measured (both sides ran here), retrospective, simulated.
"""

from __future__ import annotations

from tools.equivalence import states as S

SCHEMA = "pdr.equivalence/1.0"
DATASET_CLASSES = ("original", "regenerated", "synthetic_fixture", "retrospective", "measured", "none")
EVIDENCE = ("measured", "retrospective", "simulated", "none")
REQUIRED = ("schema", "run", "baseline", "candidate", "seeds", "dataset", "configuration", "versions", "cases", "verdict",
            "provenance", "limitations")
CASE_REQUIRED = ("id", "title", "dimension", "comparator", "criterion", "state", "evidence")


def validate(rec: dict) -> list[str]:
    errs = []
    for k in REQUIRED:
        if k not in rec:
            errs.append(f"missing {k}")
    if errs:
        return errs
    if rec["schema"] != SCHEMA:
        errs.append("wrong schema")
    if rec["dataset"].get("class") not in DATASET_CLASSES:
        errs.append("dataset.class unknown")
    ids = set()
    for c in rec["cases"]:
        for k in CASE_REQUIRED:
            if k not in c:
                errs.append(f"case {c.get('id')}: missing {k}")
        if c.get("id") in ids:
            errs.append(f"duplicate case {c.get('id')}")
        ids.add(c.get("id"))
        if c.get("state") not in S.STATES:
            errs.append(f"case {c.get('id')}: unknown state")
        if c.get("dimension") not in S.DIMENSIONS:
            errs.append(f"case {c.get('id')}: unknown dimension")
        if c.get("evidence") not in EVIDENCE:
            errs.append(f"case {c.get('id')}: unknown evidence class")
        if c.get("state") == S.EQUIVALENT and c.get("evidence") == "none":
            errs.append(f"case {c.get('id')}: equivalent without evidence")
        if c.get("state") == S.BLOCKED and not c.get("gate"):
            errs.append(f"case {c.get('id')}: blocked without a gate")
        if c.get("state") in (S.NOT_APPLICABLE, S.INCONCLUSIVE, S.NOT_EXECUTED) and not c.get("reason"):
            errs.append(f"case {c.get('id')}: {c.get('state')} needs a reason")
        if c.get("dimension") == "E" and c.get("state") in (S.EQUIVALENT, S.DIVERGENT):
            errs.append(f"case {c.get('id')}: performance is reported as values, never as equivalent or divergent")
    if rec["verdict"] != S.aggregate(rec["cases"]):
        errs.append("verdict does not match the cases")
    return errs

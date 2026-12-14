"""Equivalence states, dimensions and the global verdict (0.5-01; doc 41 §4).

States (one per case):
- EQUIVALENT     the fixed criterion was run on verified artifacts and met;
- DIVERGENT      the criterion was run on verified artifacts and failed (the difference is kept);
- INCONCLUSIVE   something ran but cannot decide: an execution or infrastructure failure, an
                 artifact that failed its integrity check, a partial or unreadable output;
- NOT_EXECUTED   not run (yet): no reference or no candidate artifact exists;
- BLOCKED        cannot run under the current gates (HAPI, generator, G-14, ...), with the gate;
- NOT_APPLICABLE nothing to compare, with the reason (e.g. X12 278: not implemented upstream).

Rules: missing evidence is never EQUIVALENT; an infrastructure failure is INCONCLUSIVE, never
DIVERGENT; a simulated comparison is labelled `simulated` and never validates a real run.

Mapping to doc 08 classes: EQUIVALENT -> EQUIVALENT (locally, until a GCP run); DIVERGENT -> NOT
EQUIVALENT; INCONCLUSIVE -> NOT SHOWN EQUIVALENT; NOT_EXECUTED and BLOCKED -> PENDING VALIDATION
(BLOCKED names its gate); NOT_APPLICABLE -> NOT APPLICABLE.
"""

from __future__ import annotations

EQUIVALENT, DIVERGENT, INCONCLUSIVE, NOT_EXECUTED, BLOCKED, NOT_APPLICABLE = (
    "equivalent", "divergent", "inconclusive", "not_executed", "blocked", "not_applicable")
STATES = (EQUIVALENT, DIVERGENT, INCONCLUSIVE, NOT_EXECUTED, BLOCKED, NOT_APPLICABLE)

DIMENSIONS = {
    "A": "data equivalence (records, schemas, types, keys, multisets, aggregates)",
    "B": "semantic equivalence (canonical content: FHIR resources, normalized JSON, check outcomes)",
    "C": "functional equivalence (the same checks pass with the same outcomes)",
    "D": "operational behaviour (lifecycle, failure, recovery, idempotence)",
    "E": "performance (measured values with conditions; never a pass criterion of A-D)",
    "F": "security (authorization behaviour; platform controls are reported as differences)",
}

DOC08_CLASS = {EQUIVALENT: "EQUIVALENT (locally)", DIVERGENT: "NOT EQUIVALENT", INCONCLUSIVE: "NOT SHOWN EQUIVALENT",
               NOT_EXECUTED: "PENDING VALIDATION", BLOCKED: "PENDING VALIDATION (blocked)", NOT_APPLICABLE: "NOT APPLICABLE"}

# CEC test outcome/status pairs (eef.core.contract.TEST_STATUS); `evidence` is measured or simulated
CEC = {EQUIVALENT: ("passed", "validated_offline"), DIVERGENT: ("failed", "failed"), INCONCLUSIVE: ("partial", "partial"),
       NOT_EXECUTED: ("not_run", "not_collected"), BLOCKED: ("not_run", "pending"), NOT_APPLICABLE: ("not_run", "not_applicable")}


def cec_pair(state: str, evidence: str) -> tuple[str, str]:
    outcome, status = CEC[state]
    if state == EQUIVALENT and evidence == "simulated":
        status = "simulated"
    return outcome, status


def aggregate(cases: list[dict]) -> dict:
    """Global verdict that keeps partial results and blocks visible.

    - `divergent` if any applicable case diverged;
    - `equivalent` only if every applicable case is equivalent, at least one ran, and none is
      simulated (a simulated pass never makes the global verdict equivalent);
    - otherwise `inconclusive` (not shown equivalent), with the counts that explain it."""
    counts = {s: 0 for s in STATES}
    for c in cases:
        counts[c["state"]] += 1
    applicable = [c for c in cases if c["state"] != NOT_APPLICABLE]
    simulated = [c["id"] for c in applicable if c.get("evidence") == "simulated"]
    if counts[DIVERGENT]:
        state = DIVERGENT
    elif applicable and all(c["state"] == EQUIVALENT for c in applicable) and not simulated:
        state = EQUIVALENT
    else:
        state = INCONCLUSIVE
    return {"state": state, "doc08_class": DOC08_CLASS[state], "counts": counts,
            "divergent": [c["id"] for c in cases if c["state"] == DIVERGENT],
            "blocked": [{"id": c["id"], "gate": c.get("gate")} for c in cases if c["state"] == BLOCKED],
            "not_executed": [c["id"] for c in cases if c["state"] == NOT_EXECUTED],
            "inconclusive": [c["id"] for c in cases if c["state"] == INCONCLUSIVE],
            "simulated": simulated,
            "retrospective": [c["id"] for c in applicable if c.get("evidence") == "retrospective"],
            "note": "partial results and blocks are kept; equivalence of one dimension never implies another"}

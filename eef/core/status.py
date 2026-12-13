"""The evidence-level vocabulary of the Common Evidence Contract and value objects.

Rules the JSON Schema cannot express are enforced here and by eef.core.contract:
- a missing value is None with a status that says why (pending, not_collected, not_applicable,
  failed, hypothesis when nothing was measured): never a zero;
- `observed`, `validated_*` and `estimated` values carry a value;
- an extrapolation is a hypothesis.
"""

from __future__ import annotations

STATUSES = ("observed", "estimated", "hypothesis", "simulated", "validated_offline", "validated_authenticated",
            "pending", "not_collected", "not_applicable", "failed", "partial")
# a value must be present for these
NEEDS_VALUE = {"observed", "estimated", "simulated", "validated_offline", "validated_authenticated"}
# a value must be absent (None) for these: absence is the information
NO_VALUE = {"pending", "not_collected", "not_applicable"}


def V(value, status: str, unit: str | None = None, source: str | None = None, note: str | None = None,
      evidence: str | None = None) -> dict:
    """Build a value object, refusing the combinations the contract forbids."""
    if status not in STATUSES:
        raise ValueError(f"unknown status {status!r}")
    if status in NEEDS_VALUE and value is None:
        raise ValueError(f"status {status} needs a value")
    if status in NO_VALUE and value is not None:
        raise ValueError(f"status {status} must have value None (got {value!r}); a missing value is never zero")
    out = {"value": value, "status": status}
    for k, x in (("unit", unit), ("source", source), ("note", note), ("evidence", evidence)):
        if x is not None:
            out[k] = x
    return out


def pending(note: str, unit: str | None = None) -> dict:
    return V(None, "pending", unit=unit, note=note)


def not_collected(note: str, unit: str | None = None) -> dict:
    return V(None, "not_collected", unit=unit, note=note)

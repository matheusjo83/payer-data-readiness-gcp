"""Stage results of the preventive security gate (contract pdr.security-gate/1.0). pdr: security-relevant

Every stage returns the same structure:

    {"contract", "implementation", "stage", "status": "pass" | "block", "subject", "inputs",
     "reasons": [{"code", "detail"}], "evidence": {...}, "evidence_class": "simulated" | "static" | "functional",
     "limits": [...], "policy": {"version", "sha256"}}

`pass` needs an empty `reasons` list; anything else is `block`. An exception inside a stage becomes a
`block` with code `internal_error` (fail closed): no caller ever receives `pass` from a stage that did
not finish. Absence of findings is never reported as completeness: coverage is a separate field.
"""

from __future__ import annotations

import functools
import hashlib
import json
from typing import Any, Callable

from tools.security.gate import CONTRACT, IMPLEMENTATION_VERSION

EVIDENCE_CLASSES = ("simulated", "static", "functional")


class GateBlocked(RuntimeError):
    """Raised by entry points when a stage result is `block`. Message: codes only, never content."""

    def __init__(self, result: dict):
        self.result = result
        codes = ",".join(sorted({r["code"] for r in result.get("reasons", [])})) or "unknown"
        super().__init__(f"pdr-security-gate: {result.get('stage')}: blocked: {codes}")


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()


def digest(obj: Any) -> str:
    return hashlib.sha256(canonical(obj)).hexdigest()


def reason(code: str, detail: str = "") -> dict:
    return {"code": code, "detail": detail[:300]}


def result(stage: str, subject: str, *, reasons: list[dict], evidence: dict | None = None, inputs: dict | None = None,
           evidence_class: str = "static", limits: list[str] | None = None, policy: dict | None = None) -> dict:
    if evidence_class not in EVIDENCE_CLASSES:
        raise ValueError("unknown evidence class")
    return {"contract": CONTRACT, "implementation": IMPLEMENTATION_VERSION, "stage": stage, "subject": subject,
            "status": "pass" if not reasons else "block", "inputs": inputs or {}, "reasons": reasons,
            "evidence": evidence or {}, "evidence_class": evidence_class, "limits": limits or [],
            "policy": {"version": (policy or {}).get("version"), "sha256": digest(policy) if policy else None}}


def fail_closed(stage: str) -> Callable:
    """Decorator: any exception in the stage becomes a block result (never a pass)."""

    def wrap(fn: Callable) -> Callable:
        @functools.wraps(fn)
        def inner(*a, **kw) -> dict:
            try:
                out = fn(*a, **kw)
            except Exception as e:  # noqa: BLE001 - fail closed on anything
                return result(stage, str(kw.get("subject") or (a[0] if a and isinstance(a[0], str) else "?")),
                              reasons=[reason("internal_error", type(e).__name__)])
            if not isinstance(out, dict) or out.get("status") not in ("pass", "block"):
                return result(stage, "?", reasons=[reason("internal_error", "malformed stage result")])
            if out["status"] == "pass" and out.get("reasons"):
                out["status"] = "block"
            return out
        return inner
    return wrap


def require_pass(res: dict) -> dict:
    if not isinstance(res, dict) or res.get("status") != "pass" or res.get("reasons"):
        raise GateBlocked(res if isinstance(res, dict) else {"stage": "?", "reasons": [reason("internal_error")]})
    return res

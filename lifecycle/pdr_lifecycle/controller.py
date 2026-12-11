"""Pipeline controller (backlog 0.3-07): runs the campaign's pipeline workflow under the campaign
lease, so the pipeline never runs concurrently with another campaign, a cleanup or the watchdog of
the same deployment (doc 10 §3). Offline: the Workflows client is injected.

Workflows `executions.create` has no idempotency key either [D: Workflows REST reference, request
body `Execution`]: an ambiguous start is reconciled from the list of executions (the argument
carries the campaign run id), never retried blindly (doc 10 §2.1).

Outcomes: "succeeded", "failed", "rejected", "needs_reconciliation" (the workflow's own, or an
ambiguous start nobody can resolve), "lease_lost" (stopped watching; a successor holds the lease
and owns what happens next), "lease_unavailable" (the lease store cannot be read: stop watching,
fail closed), "busy" (another holder: nothing started).
"""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Protocol

from . import lease as leases


class Ambiguous(Exception):
    """The start request's outcome is unknown (timeout, connection lost, 5xx, 429)."""


class Workflows(Protocol):
    def start(self, argument: dict) -> str: ...            # execution name; may raise Ambiguous
    def list_recent(self) -> list[dict]: ...                # [{"name", "argument" (JSON text), "state"}]
    def get(self, name: str) -> dict: ...                   # {"state", "result" (JSON text)}


TERMINAL = {"SUCCEEDED", "FAILED", "CANCELLED"}


@dataclass
class Outcome:
    status: str
    execution: str | None = None
    detail: dict = field(default_factory=dict)


def _find(wf: Workflows, campaign_run: str) -> list[dict]:
    out = []
    for ex in wf.list_recent():
        try:
            arg = json.loads(ex.get("argument") or "{}")
        except ValueError:
            continue
        if isinstance(arg, dict) and arg.get("campaign_run") == campaign_run:
            out.append(ex)
    return out


def run_pipeline(lock: leases.Lease, wf: Workflows, campaign_run: str, *, poll_s: float = 30,
                 max_polls: int = 10_000, sleep: Callable[[float], None] = time.sleep,
                 release: bool = False) -> Outcome:
    """`release`: give the lease back at the end. Default False: the campaign keeps it for export
    and destroy (doc 10 §1), which release it last."""
    try:
        lock.acquire()
    except leases.LeaseBusy as exc:
        return Outcome("busy", detail={"reason": str(exc)})
    try:
        existing = _find(wf, campaign_run)  # a restarted controller adopts, never starts twice
        if len(existing) > 1:
            return Outcome("needs_reconciliation", detail={"executions": [e["name"] for e in existing]})
        if existing:
            name = existing[0]["name"]
        else:
            lock.intent(f"start workflow {campaign_run}", min_remaining_s=60)
            try:
                name = wf.start({"campaign_run": campaign_run})
            except Ambiguous as exc:
                found = _find(wf, campaign_run)
                if len(found) != 1:
                    return Outcome("needs_reconciliation", detail={"start": str(exc), "found": len(found)})
                name = found[0]["name"]
        for _ in range(max_polls):
            lock.renew()  # LeaseLost: a successor took over; stop watching
            ex = wf.get(name)
            if ex["state"] in TERMINAL:
                result = json.loads(ex.get("result") or "{}") if ex["state"] == "SUCCEEDED" else {}
                status = result.get("status", "failed") if ex["state"] == "SUCCEEDED" else "failed"
                return Outcome(status, name, {"state": ex["state"], "result": result})
            sleep(poll_s)
        return Outcome("needs_reconciliation", name, {"reason": "still running after max_polls"})
    except leases.LeaseLost as exc:
        return Outcome("lease_lost", detail={"reason": str(exc)})
    except leases.LeaseUnavailable as exc:
        return Outcome("lease_unavailable", detail={"reason": str(exc)})
    finally:
        if release and lock.held:
            lock.release("pipeline-done")

"""Cleanup of one registered deployment: plan, execute, verify (doc 11 §1; ADR 0008; backlog 0.2-09).

Cloud-neutral core; GCP calls are injected (`deleter`, inventories). Written for this repository;
the stage structure follows the AWS design (payer-data-readiness-aws document 19, read-only
reference, no code copied).

- `assess`: the ownership cross-check. A resource is eligible only if it is in the deployment's
  campaign project and region, outside the control project and the protected names, its labels
  name this deployment, its name carries the deployment prefix, and it is in the Terraform state
  (or is a service-created kind of the closed list). Any disagreement between these sources is an
  **inconsistency**, and inconsistency blocks the destructive phase (never "delete what looks ours").
- `plan_document`: the eligible set with a SHA-256 digest; `execute` refuses a plan whose digest
  does not match or whose items are no longer eligible.
- `Executor`: each destructive call is preceded by a fencing write to the lease (`intent`); lease
  loss stops it at once; a failed call is recorded and the run continues, so the next run resumes
  (idempotent: what is already gone is skipped); evidence holders wait for verified evidence;
  resources with a pending long-running operation are not re-issued.
- `verify`: `audited-clean` only if every service was listed, nothing of the deployment remains,
  no operation is pending and ownership is consistent; a listing gap gives `audit-incomplete`.
"""

from __future__ import annotations

import datetime as dt
import hashlib
import json
import re
from collections.abc import Callable
from dataclasses import dataclass, field

from . import lease as leases
from .inventory import (BILLABLE, DELETE_ORDER, DEPLOYMENT_ID, EVIDENCE_HOLDERS, SERVICE_CREATED, UNLABELLED,
                        Inventory, Resource)

REGION = "us-central1"
# Control-plane names: never touched, whatever their labels say (doc 07, doc 10 §5).
PROTECTED_NAME = re.compile(r"^(pdr-state|pdr-evidence|pdr-images|pdr-watchdog|pdr-scheduler|pdr-github|"
                            r"pdr-deploy|pdr-run|pdr-cleanup|pdr-audit|pdr-publish)(-|$)")
REGISTRY_STATUSES = {"active", "destroying", "destroyed", "audited-clean", "audit-incomplete", "residual"}
EXIT = {"audited-clean": 0, "residual": 1, "audit-incomplete": 1, "refused": 2, "inconsistent": 3, "locked": 4}


class Refused(RuntimeError):
    pass


@dataclass(frozen=True)
class Entry:
    """The registry entry `registry/<deployment_id>.json` (doc 10 §1, step 5)."""

    deployment_id: str
    campaign_project: str
    region: str
    status: str
    expires_at: int
    operations: tuple[dict, ...] = ()  # long-running operations already issued: {"key", "op", "done"}

    @classmethod
    def parse(cls, doc: dict, deployment_id: str, control_project: str) -> Entry:
        if not DEPLOYMENT_ID.match(deployment_id):
            raise Refused(f"invalid deployment id {deployment_id!r}")
        if doc.get("deployment_id") != deployment_id:
            raise Refused("registry entry names another deployment")
        project, region, status = doc.get("campaign_project"), doc.get("region"), doc.get("status")
        if not project or project == control_project:
            raise Refused("registry entry points at no campaign project, or at the control project")
        if region != REGION:
            raise Refused(f"registry region {region!r} is not {REGION} (Q-02)")
        if status not in REGISTRY_STATUSES:
            raise Refused(f"unknown registry status {status!r}")
        expires = doc.get("expires_at")
        if not isinstance(expires, int) or isinstance(expires, bool):
            raise Refused("registry expires_at is not an integer epoch")
        return cls(deployment_id, project, region, status, expires, tuple(doc.get("operations") or ()))

    @property
    def prefix(self) -> str:
        return f"pdr-{self.deployment_id}"

    def pending(self) -> set[str]:
        return {o["key"] for o in self.operations if not o.get("done")}


@dataclass
class Assessment:
    eligible: list[Resource] = field(default_factory=list)
    protected: list[tuple[Resource, str]] = field(default_factory=list)
    inconsistent: list[tuple[Resource, str]] = field(default_factory=list)
    orphans: list[Resource] = field(default_factory=list)  # name and labels agree, not in state
    warnings: list[str] = field(default_factory=list)
    foreign: int = 0

    @property
    def consistent(self) -> bool:
        return not self.inconsistent


def protected_reason(r: Resource, control_project: str) -> str | None:
    if r.project == control_project:
        return "control project"
    if PROTECTED_NAME.match(r.name):
        return "protected name"
    if r.kind == "compute-network" and r.name == "default":
        return "default network (deleted by bootstrap, never by cleanup)"
    return None


def assess(entry: Entry, inv: Inventory, state_keys: set[str] | None, control_project: str,
           include_orphans: bool = False) -> Assessment:
    """`state_keys`: Resource.key of every resource in the campaign's Terraform state, or None when
    the state could not be read (then only service-created kinds can be eligible).

    Revised in the v0.2.0 review (doc 11 §1):
    - kinds without labels in GCP (networks, subnetworks, firewalls, service networking
      connections) are owned by name prefix + state + project;
    - labels **missing** on a named resource in the state are a warning (label drift), not an
      inconsistency: stripping labels must not stop the cleanup;
    - labels naming **another** deployment, a resource outside the registered project or region,
      or a labelled resource without the prefix are inconsistencies and block every destructive call;
    - a resource whose name and labels agree but which is not in the state (Terraform interrupted
      between create and state write) is an **orphan**: reported, never deleted silently, eligible
      only when the plan was made with `include_orphans` (an explicit decision recorded in the
      plan). Orphans do not block the rest of the cleanup.
    """

    a = Assessment()
    for r in inv.resources:
        reason = protected_reason(r, control_project)
        named = r.name.startswith(entry.prefix + "-") or r.name == entry.prefix
        dep = r.deployment()
        claims = dep == entry.deployment_id or named
        if reason:
            if claims:
                a.protected.append((r, reason))
            else:
                a.foreign += 1
            continue
        if not claims:
            a.foreign += 1
            continue
        conflicts = []
        if r.project != entry.campaign_project:
            conflicts.append("outside the registered campaign project")
        if r.region not in (entry.region, "global"):
            conflicts.append(f"region {r.region}")
        if dep is not None and dep != entry.deployment_id:
            conflicts.append(f"labels name deployment {dep!r}")
        if not named:
            conflicts.append("name without the deployment prefix")
        if state_keys is None and r.kind not in SERVICE_CREATED:
            conflicts.append("state unreadable")
        if conflicts:
            a.inconsistent.append((r, "; ".join(conflicts)))
            continue
        if dep is None and r.kind not in UNLABELLED:
            a.warnings.append(f"{r.key}: ownership labels missing (label drift); owned by name and state")
        in_state = state_keys is not None and r.key in state_keys
        if in_state or r.kind in SERVICE_CREATED:
            a.eligible.append(r)
        elif dep is None and r.kind not in UNLABELLED:
            a.inconsistent.append((r, "not in the Terraform state and no ownership labels"))
        else:
            a.orphans.append(r)
            if include_orphans:
                a.eligible.append(r)
    a.eligible.sort(key=_order)
    return a


def _order(r: Resource) -> tuple[int, str]:
    return (DELETE_ORDER.index(r.kind) if r.kind in DELETE_ORDER else len(DELETE_ORDER), r.key)


def _digest(doc: dict) -> str:
    return hashlib.sha256(json.dumps(doc, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def plan_document(entry: Entry, a: Assessment, now: dt.datetime) -> dict:
    body = {
        "schema": 1, "deployment_id": entry.deployment_id, "campaign_project": entry.campaign_project,
        "created_at": now.astimezone(dt.UTC).isoformat(timespec="seconds"),
        "eligible": [r.key for r in a.eligible],
        "protected": sorted(f"{r.key}: {why}" for r, why in a.protected),
        "inconsistent": sorted(f"{r.key}: {why}" for r, why in a.inconsistent),
        "orphans": sorted(r.key for r in a.orphans),
        "orphans_included": any(r in a.eligible for r in a.orphans),
        "warnings": sorted(a.warnings),
        "destructive_phase": "allowed" if a.consistent else "blocked",
    }
    return {**body, "sha256": _digest(body)}


def check_plan(plan: dict, entry: Entry, current: Assessment) -> list[str]:
    """Problems that make `execute` refuse the plan (doc 11 §1: revalidate digest and eligible set)."""

    out = []
    body = {k: v for k, v in plan.items() if k != "sha256"}
    if plan.get("sha256") != _digest(body):
        out.append("plan digest mismatch")
    if plan.get("deployment_id") != entry.deployment_id or plan.get("campaign_project") != entry.campaign_project:
        out.append("plan is for another deployment or project")
    if plan.get("destructive_phase") != "allowed":
        out.append("plan has the destructive phase blocked")
    if not current.consistent:
        out.append(f"{len(current.inconsistent)} ownership inconsistenc(ies) now")
    now_eligible = {r.key for r in current.eligible}
    for key in plan.get("eligible", []):
        if key not in now_eligible and any(r.key == key for r, _ in current.inconsistent + current.protected):
            out.append(f"no longer eligible: {key}")
    return out


@dataclass
class Journal:
    """Append-only record of the destructive phase; persisted by the caller after each event."""

    events: list[dict] = field(default_factory=list)

    def add(self, **event) -> None:
        self.events.append(event)


class Executor:
    def __init__(self, lease: leases.Lease, deleter: Callable[[Resource], str | None], journal: Journal,
                 min_remaining_s: float = 30.0, before_bucket: Callable[[Resource], dict] | None = None):
        """`deleter` issues the delete and returns an operation name for a long-running operation
        (recorded so a later holder waits instead of re-issuing) or None when done.

        `before_bucket` runs before a bucket's delete: the incomplete-multipart abort of
        `pdr_lifecycle.multipart.clean` for the campaign prefix (A-10 §7). It returns the report;
        uploads left behind (active, failed or deferred) keep the bucket for the next run."""

        self.lease, self.deleter, self.journal, self.min_remaining_s = lease, deleter, journal, min_remaining_s
        self.before_bucket = before_bucket

    def execute(self, plan: dict, entry: Entry, current: Assessment, evidence_verified: bool) -> dict:
        problems = check_plan(plan, entry, current)
        if problems:
            self.journal.add(event="refused", problems=problems)
            raise Refused("; ".join(problems))
        planned = set(plan["eligible"])
        pending = entry.pending()
        result = {"deleted": [], "operations": [], "skipped": {}, "failed": {}, "stopped": None}
        for r in current.eligible:
            if r.key not in planned:
                result["skipped"][r.key] = "not in the plan (new since planning)"
                continue
            if r.gone:
                result["skipped"][r.key] = "already being deleted"
                continue
            if r.key in pending:
                result["skipped"][r.key] = "a long-running operation is pending"
                continue
            if r.kind in EVIDENCE_HOLDERS and not evidence_verified:
                result["skipped"][r.key] = "holds evidence; export not verified"
                continue
            try:
                gen = self.lease.intent(f"delete {r.key}", min_remaining_s=self.min_remaining_s)
            except (leases.LeaseLost, leases.LeaseUnavailable, leases.LeaseError) as exc:
                result["stopped"] = f"{type(exc).__name__}: {exc}"
                self.journal.add(event="stopped", key=r.key, reason=result["stopped"])
                break
            self.journal.add(event="intent", key=r.key, lease_generation=gen)
            if r.kind == "storage-bucket" and self.before_bucket is not None:
                try:
                    mp = self.before_bucket(r)
                except Exception as exc:  # noqa: BLE001
                    mp = {"error": f"{type(exc).__name__}"}
                self.journal.add(event="multipart", key=r.key, report=mp)
                left = mp.get("error") or sum(mp.get(k, 0) for k in ("active", "failed", "deferred"))
                if left or mp.get("remaining_after"):
                    result["skipped"][r.key] = "incomplete multipart uploads remain; retried next run"
                    continue
            try:
                op = self.deleter(r)
            except Exception as exc:  # noqa: BLE001 - every failure is recorded; the run continues
                result["failed"][r.key] = f"{type(exc).__name__}: {exc}"[:300]
                self.journal.add(event="failed", key=r.key, error=result["failed"][r.key])
                continue
            if op:
                result["operations"].append({"key": r.key, "op": op, "done": False})
                self.journal.add(event="operation", key=r.key, op=op)
            else:
                result["deleted"].append(r.key)
                self.journal.add(event="deleted", key=r.key)
        return result


def remaining(entry: Entry, inv: Inventory, control_project: str) -> list[Resource]:
    """What the residual audit still finds of the deployment (by label or by name prefix)."""

    out = []
    for r in inv.resources:
        if r.project == control_project or r.gone:
            continue
        if r.deployment() == entry.deployment_id or r.name.startswith(entry.prefix + "-") or r.name == entry.prefix:
            out.append(r)
    return out


def reconcile(operations: list[dict], op_status: Callable[[str], str], inv: Inventory) -> list[dict]:
    """Asynchronous deletes (Cloud SQL, Compute and Cloud Run return long-running operations):
    an operation is done only when the service reports it DONE **and** the resource no longer
    appears in a fresh inventory. `op_status(op)` returns "DONE", "RUNNING", "ERROR" or "UNKNOWN"."""

    present = {r.key for r in inv.resources if not r.gone}
    out = []
    for o in operations:
        status = op_status(o["op"])
        done = status == "DONE" and o["key"] not in present
        out.append({**o, "done": done, "status": status if not (status == "DONE" and not done) else "DONE-BUT-PRESENT"})
    return out


def verify(entry: Entry, inv: Inventory, control_project: str, operations: list[dict] | None = None) -> dict:
    left = remaining(entry, inv, control_project)
    pending = [o for o in (operations or []) if not o.get("done")] + \
        [o for o in entry.operations if not o.get("done")]
    if not inv.complete:
        status = "audit-incomplete"
    elif left or pending:
        status = "residual"
    else:
        status = "audited-clean"
    by_kind: dict[str, int] = {}
    for r in left:
        by_kind[r.kind] = by_kind.get(r.kind, 0) + 1
    return {"status": status, "remaining": sorted(r.key for r in left), "pending_operations": len(pending),
            "unlisted_services": inv.missing(), "remaining_by_kind": dict(sorted(by_kind.items())),
            "remaining_billable": sorted(r.key for r in left if r.kind in BILLABLE)}
